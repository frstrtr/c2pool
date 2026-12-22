// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::Socket's inbound payload buffer grows with the bytes received.
//
// Socket::read_length used to resize the payload buffer to the declared
// message_length (cap 32 MiB) as soon as the 24-byte header arrived, before
// any payload byte. The payload is now read Socket::PAYLOAD_READ_CHUNK
// (64 KiB) bytes at a time, each piece into a buffer just grown to hold it:
//   * a header declaring 32 MiB followed by nothing holds at most one chunk;
//   * a partly sent payload holds at most twice (bytes received + one chunk),
//     the capacity growing geometrically and never past the declared length;
//   * every message is delivered byte-identical, across chunk boundaries;
//   * a checksum mismatch and a length above the cap still end in an error;
//   * the cap is a per-socket setting (Socket::set_max_message_length), and a
//     core::Factory gives its value to every socket it dials or accepts.
//
// The in-flight packet is reached through core::SocketTestAccess (a friend of
// core::Socket). IPv4 loopback only. Folded into the existing core_test
// target, never a new add_executable (the #769 "Not Run" trap).

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio.hpp>

#include <core/factory.hpp>
#include <core/hash.hpp>  // packet.hpp uses Hash without including it
#include <core/message.hpp>
#include <core/netaddress.hpp>
#include <core/packet.hpp>
#include <core/socket.hpp>

namespace core {

struct SocketTestAccess
{
    // The packet the socket is reading now (null before init()).
    static std::shared_ptr<const Packet> inbound(const Socket& s) { return s.m_inbound.lock(); }
};

} // namespace core

namespace {

using boost::asio::ip::tcp;
using core::Socket;
using core::SocketTestAccess;

constexpr size_t kChunk = Socket::PAYLOAD_READ_CHUNK;
constexpr size_t kHeader = 4 + 12 + 4 + 4;  // prefix | command | length | checksum

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> p{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return p;
}

struct Delivered
{
    std::string command;
    std::vector<std::byte> payload;
};

struct RecordingCommunicator : public core::ICommunicator
{
    std::vector<Delivered> got;
    std::vector<std::string> errors;

    void error(const message_error_type& err, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        errors.push_back(err);
    }
    void error(const boost::system::error_code& ec, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        errors.push_back("ec: " + ec.message());
    }
    void handle(std::unique_ptr<RawMessage> msg, const NetService&) override
    {
        Delivered d;
        d.command = std::string(msg->m_command.c_str());
        d.payload.assign(msg->m_data.data(), msg->m_data.data() + msg->m_data.size());
        got.push_back(std::move(d));
    }
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// Payload bytes that differ per message and per offset, so a byte read into
// the wrong place, or from the wrong message, shows up as a mismatch.
std::vector<std::byte> pattern(size_t n, uint8_t seed)
{
    std::vector<std::byte> v(n);
    for (size_t i = 0; i < n; ++i)
        v[i] = std::byte(static_cast<uint8_t>((i * 31u + seed * 7u + (i >> 16)) % 251u));
    return v;
}

std::vector<std::byte> frame(const char* command, const std::vector<std::byte>& payload)
{
    auto msg = std::make_unique<RawMessage>(command, PackStream(std::span<const std::byte>(payload)));
    auto stream = core::Packet::from_message(test_prefix(), msg);
    return std::vector<std::byte>(stream.data(), stream.data() + stream.size());
}

// A header alone: the prefix, `command`, a declared payload length and a
// checksum field, with no payload bytes after it.
std::vector<std::byte> header_only(const char* command, uint32_t declared)
{
    std::vector<std::byte> h(test_prefix());
    std::byte cmd[12] = {};
    std::memcpy(cmd, command, std::strlen(command));
    h.insert(h.end(), cmd, cmd + 12);
    for (int i = 0; i < 4; ++i)
        h.push_back(std::byte(static_cast<uint8_t>(declared >> (8 * i))));
    for (int i = 0; i < 4; ++i)
        h.push_back(std::byte{0});
    return h;
}

// Writes a buffer to a socket `piece` bytes at a time (0: all at once).
struct PieceWriter : public std::enable_shared_from_this<PieceWriter>
{
    tcp::socket& out;
    std::vector<std::byte> buf;
    size_t piece;
    size_t off = 0;

    PieceWriter(tcp::socket& o, std::vector<std::byte> b, size_t p)
        : out(o), buf(std::move(b)), piece(p ? p : std::max<size_t>(buf.size(), 1)) {}

    void next()
    {
        if (off >= buf.size()) return;
        const size_t n = std::min(piece, buf.size() - off);
        boost::asio::async_write(out, boost::asio::buffer(buf.data() + off, n),
            [self = shared_from_this(), n](const boost::system::error_code& ec, std::size_t) {
                if (ec) return;
                self->off += n;
                self->next();
            });
    }
};

// A core::Socket reading from a raw loopback peer on one io_context.
struct Rig
{
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> peer;
    RecordingCommunicator comm;
    std::shared_ptr<Socket> sock;

    explicit Rig(uint32_t cap = Socket::DEFAULT_MAX_MESSAGE_LENGTH)
    {
        acceptor.listen();
        auto local = std::make_unique<tcp::socket>(ioc);
        local->connect(acceptor.local_endpoint());
        peer = std::make_unique<tcp::socket>(acceptor.accept());
        sock = std::make_shared<Socket>(std::move(local), core::outgoing, &comm,
                                        std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        if (cap != Socket::DEFAULT_MAX_MESSAGE_LENGTH)
            sock->set_max_message_length(cap);
        sock->init();
    }

    ~Rig()
    {
        sock->close();
        boost::system::error_code ec;
        peer->close(ec);
        ioc.restart();
        ioc.poll();
    }

    // Send `bytes` from the peer, `piece` bytes per write (0: one write), on
    // this io_context, so the socket under test reads while the peer writes.
    void send(std::vector<std::byte> bytes, size_t piece = 0)
    {
        auto w = std::make_shared<PieceWriter>(*peer, std::move(bytes), piece);
        w->next();
    }

    // Run until `done()` or ~5 s.
    template <typename Pred>
    bool run_until(Pred done)
    {
        const auto t0 = std::chrono::steady_clock::now();
        ioc.restart();
        while (!done() && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
            ioc.run_for(std::chrono::milliseconds(10));
        return done();
    }

    void settle() { ioc.restart(); ioc.run_for(std::chrono::milliseconds(100)); }

    std::shared_ptr<const core::Packet> inbound() const { return SocketTestAccess::inbound(*sock); }
};

} // namespace

// A header declaring the 32 MiB maximum, then nothing: the socket holds at
// most one chunk for that payload. Before the change the buffer was resized
// to the full 32 MiB as soon as the header arrived.
TEST(SocketPayload, HeaderOnlyPeerHoldsAtMostOneChunk)
{
    Rig rig;
    const uint32_t declared = Socket::DEFAULT_MAX_MESSAGE_LENGTH;
    rig.send(header_only("block", declared));

    ASSERT_TRUE(rig.run_until([&] { auto p = rig.inbound(); return p && !p->payload.empty(); }))
        << "the payload read never started";
    rig.settle();

    auto p = rig.inbound();
    ASSERT_TRUE(p);
    EXPECT_EQ(p->message_length, declared);
    EXPECT_LE(p->payload.capacity(), kChunk)
        << "payload buffer holds " << p->payload.capacity() << " bytes for a header alone";
    EXPECT_EQ(p->payload.size(), kChunk);
    EXPECT_TRUE(rig.comm.got.empty());
    EXPECT_TRUE(rig.comm.errors.empty());
}

// A header declaring 32 MiB, then 1 MiB + 7 payload bytes: the buffer stays
// within twice (bytes received + one chunk), far below the declared length.
TEST(SocketPayload, PartlySentPayloadHoldsAtMostTwiceWhatArrived)
{
    Rig rig;
    const uint32_t declared = Socket::DEFAULT_MAX_MESSAGE_LENGTH;
    const size_t sent = 1024 * 1024 + 7;
    auto bytes = header_only("block", declared);
    const auto body = pattern(sent, 3);
    bytes.insert(bytes.end(), body.begin(), body.end());
    rig.send(std::move(bytes));

    // Every full chunk received; the read of the chunk holding the last 7
    // bytes is pending.
    const size_t issued = (sent / kChunk + 1) * kChunk;
    ASSERT_TRUE(rig.run_until([&] { auto p = rig.inbound(); return p && p->payload.size() >= issued; }))
        << "the payload reads stalled";
    rig.settle();

    auto p = rig.inbound();
    ASSERT_TRUE(p);
    EXPECT_EQ(p->payload.size(), issued);
    EXPECT_LE(p->payload.capacity(), 2 * (sent + kChunk));
    EXPECT_LT(p->payload.capacity(), size_t{declared});
    // The capacity grows geometrically (64 KiB doubling to 2 MiB here), not
    // one chunk at a time: a buffer sized to the bytes issued so far would
    // copy the payload once per chunk.
    EXPECT_GT(p->payload.capacity(), issued)
        << "the capacity follows the bytes one chunk at a time";
    EXPECT_TRUE(std::equal(body.begin(), body.begin() + (sent / kChunk) * kChunk, p->payload.begin()))
        << "the received chunks differ from the bytes sent";
    EXPECT_TRUE(rig.comm.got.empty());
    EXPECT_TRUE(rig.comm.errors.empty());
}

// A payload declared 2*chunk+1 bytes long, sent up to its last byte: the
// buffer for the last one-byte read is exactly the declared length (the
// doubling stops at the declared length), and the message is delivered
// byte-identical once the last byte arrives.
TEST(SocketPayload, CapacityNeverExceedsTheDeclaredLength)
{
    Rig rig;
    const size_t declared = 2 * kChunk + 1;
    const auto body = pattern(declared, 11);
    auto wire = frame("block", body);
    const std::vector<std::byte> last(wire.end() - 1, wire.end());
    wire.pop_back();
    rig.send(std::move(wire));

    ASSERT_TRUE(rig.run_until([&] { auto p = rig.inbound(); return p && p->payload.size() >= declared; }))
        << "the payload reads stalled";
    rig.settle();
    {
        auto p = rig.inbound();
        ASSERT_TRUE(p);
        EXPECT_EQ(p->message_length, declared);
        EXPECT_EQ(p->payload.size(), declared);
        EXPECT_EQ(p->payload.capacity(), declared)
            << "the capacity went past the declared length";
    }
    EXPECT_TRUE(rig.comm.got.empty());

    rig.send(last);
    ASSERT_TRUE(rig.run_until([&] { return !rig.comm.got.empty() || !rig.comm.errors.empty(); }));
    EXPECT_TRUE(rig.comm.errors.empty()) << rig.comm.errors.front();
    ASSERT_EQ(rig.comm.got.size(), 1u);
    EXPECT_EQ(rig.comm.got[0].command, "block");
    EXPECT_TRUE(rig.comm.got[0].payload == body);
}

// Messages of 0, 1, chunk-1, chunk, chunk+1 and 3*chunk+7 payload bytes,
// back to back: each is delivered with its exact command and payload bytes,
// whether the peer sends them in one write or in 4093-byte pieces.
TEST(SocketPayload, MessagesDeliveredByteIdenticalAcrossChunkBoundaries)
{
    const std::vector<size_t> sizes{0, 1, kChunk - 1, kChunk, kChunk + 1, 3 * kChunk + 7};
    for (size_t piece : {size_t{0}, size_t{4093}})
    {
        SCOPED_TRACE("peer write size " + (piece ? std::to_string(piece) : std::string("all")));
        Rig rig;
        std::vector<Delivered> want;
        std::vector<std::byte> wire;
        for (size_t i = 0; i < sizes.size(); ++i)
        {
            Delivered d{"m" + std::to_string(i), pattern(sizes[i], static_cast<uint8_t>(i + 1))};
            const auto f = frame(d.command.c_str(), d.payload);
            ASSERT_EQ(f.size(), kHeader + sizes[i]);
            wire.insert(wire.end(), f.begin(), f.end());
            want.push_back(std::move(d));
        }
        rig.send(std::move(wire), piece);

        ASSERT_TRUE(rig.run_until([&] { return rig.comm.got.size() >= want.size() || !rig.comm.errors.empty(); }));
        EXPECT_TRUE(rig.comm.errors.empty()) << rig.comm.errors.front();
        ASSERT_EQ(rig.comm.got.size(), want.size());
        for (size_t i = 0; i < want.size(); ++i)
        {
            EXPECT_EQ(rig.comm.got[i].command, want[i].command) << "message " << i;
            ASSERT_EQ(rig.comm.got[i].payload.size(), want[i].payload.size()) << "message " << i;
            EXPECT_TRUE(rig.comm.got[i].payload == want[i].payload)
                << "message " << i << " (" << sizes[i] << " bytes) delivered different bytes";
        }
        // The socket is reading the next message, with nothing held for it.
        auto p = rig.inbound();
        ASSERT_TRUE(p);
        EXPECT_EQ(p->payload.capacity(), 0u);
    }
}

// A payload whose checksum field does not match still ends in the checksum
// error and is not delivered, for a one-chunk and a multi-chunk payload.
TEST(SocketPayload, ChecksumMismatchStillErrors)
{
    for (size_t n : {size_t{100}, kChunk + 1, 3 * kChunk + 7})
    {
        SCOPED_TRACE("payload " + std::to_string(n));
        Rig rig;
        auto f = frame("tx", pattern(n, 9));
        f[4 + 12 + 4] ^= std::byte{0x01};  // first checksum byte
        rig.send(std::move(f));

        ASSERT_TRUE(rig.run_until([&] { return !rig.comm.errors.empty() || !rig.comm.got.empty(); }));
        EXPECT_TRUE(rig.comm.got.empty());
        ASSERT_EQ(rig.comm.errors.size(), 1u);
        EXPECT_EQ(rig.comm.errors[0], "Socket::message_processing missmatch checksum!");
    }
}

// A declared length one above the cap still ends in the cap error; a length
// equal to the cap is read. Both for the
// default cap and for a cap set on the socket.
TEST(SocketPayload, LengthAboveCapStillErrors)
{
    {
        Rig rig;
        const uint32_t over = Socket::DEFAULT_MAX_MESSAGE_LENGTH + 1;
        rig.send(header_only("block", over));
        ASSERT_TRUE(rig.run_until([&] { return !rig.comm.errors.empty(); }));
        ASSERT_EQ(rig.comm.errors.size(), 1u);
        EXPECT_EQ(rig.comm.errors[0], "message_length " + std::to_string(over) + " exceeds cap "
                                          + std::to_string(Socket::DEFAULT_MAX_MESSAGE_LENGTH));
        EXPECT_TRUE(rig.comm.got.empty());
    }
    {
        const uint32_t cap = 3 * kChunk + 7;
        Rig rig(cap);
        EXPECT_EQ(rig.sock->max_message_length(), cap);
        const auto at_cap = pattern(cap, 5);
        auto wire = frame("ok", at_cap);
        const auto over = header_only("big", cap + 1);
        wire.insert(wire.end(), over.begin(), over.end());
        rig.send(std::move(wire));
        ASSERT_TRUE(rig.run_until([&] { return !rig.comm.errors.empty(); }));
        ASSERT_EQ(rig.comm.got.size(), 1u);
        EXPECT_TRUE(rig.comm.got[0].payload == at_cap);
        ASSERT_EQ(rig.comm.errors.size(), 1u);
        EXPECT_EQ(rig.comm.errors[0], "message_length " + std::to_string(cap + 1) + " exceeds cap "
                                          + std::to_string(cap));
    }
}

namespace {

struct CapProbeNode : public core::ICommunicator,
                      public core::INetwork,
                      public core::Factory<core::Server, core::Client>
{
    explicit CapProbeNode(boost::asio::io_context* c)
        : core::Factory<core::Server, core::Client>(c, this, "kat-sockcap") {}

    std::vector<std::shared_ptr<Socket>> sockets;
    std::vector<std::string> errors;

    void error(const message_error_type& err, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        errors.push_back(err);
    }
    void error(const boost::system::error_code& ec, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        errors.push_back("ec: " + ec.message());
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
    void connected(std::shared_ptr<Socket> s) override { sockets.push_back(std::move(s)); }
    void disconnect() override {}
};

} // namespace

// A Factory gives every socket it accepts or dials the cap set on it; the
// default stays Socket::DEFAULT_MAX_MESSAGE_LENGTH.
TEST(SocketPayload, FactorySocketsCarryTheFactoryCap)
{
    for (uint32_t cap : {uint32_t{0}, uint32_t{1000}})
    {
        SCOPED_TRACE("cap " + std::to_string(cap));
        boost::asio::io_context ioc;
        CapProbeNode probe(&ioc);
        CapProbeNode* node = &probe;
        if (cap) node->set_max_message_length(cap);
        const uint32_t want = cap ? cap : Socket::DEFAULT_MAX_MESSAGE_LENGTH;

        // Inbound: the Factory's Server accepts a raw client.
        ASSERT_TRUE(node->listen_on("127.0.0.1", 0));
        tcp::socket client(ioc);
        client.connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), node->listen_port()));

        // Outbound: the Factory's Client dials a raw listener.
        tcp::acceptor raw(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        raw.listen();
        tcp::socket dialled(ioc);
        raw.async_accept(dialled, [](const boost::system::error_code&) {});
        node->connect(NetService(std::string("127.0.0.1"), raw.local_endpoint().port()));

        const auto t0 = std::chrono::steady_clock::now();
        while (node->sockets.size() < 2 && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
            ioc.run_for(std::chrono::milliseconds(10));
        ASSERT_EQ(node->sockets.size(), 2u);
        for (const auto& s : node->sockets)
            EXPECT_EQ(s->max_message_length(), want)
                << (s->type() == core::incoming ? "accepted" : "dialled") << " socket";

        // The accepted socket ends the connection at that cap + 1.
        if (cap)
        {
            const auto over = header_only("big", cap + 1);
            boost::asio::write(client, boost::asio::buffer(over.data(), over.size()));
            const auto t1 = std::chrono::steady_clock::now();
            while (node->errors.empty() && std::chrono::steady_clock::now() - t1 < std::chrono::seconds(5))
                ioc.run_for(std::chrono::milliseconds(10));
            ASSERT_EQ(node->errors.size(), 1u);
            EXPECT_EQ(node->errors[0], "message_length " + std::to_string(cap + 1) + " exceeds cap "
                                           + std::to_string(cap));
        }

        for (const auto& s : node->sockets)
            s->close();
        boost::system::error_code ec;
        client.close(ec);
        dialled.close(ec);
        ioc.restart();
        ioc.poll();
    }
}
