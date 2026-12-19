// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <boost/asio.hpp>
#include <optional>
#include <string>

#include <core/accept_backoff.hpp>
#include <core/log.hpp>
#include <core/dial.hpp>
#include <core/socket.hpp>
#include <core/inetwork.hpp>
#include <core/addr_store.hpp>
#include <core/node_interface.hpp>

namespace io = boost::asio;

namespace core
{
// INetwork moved to core/inetwork.hpp (included above) so socket.hpp can see
// its full definition. See that header for the Bug 3 enable_shared_from_this
// rationale.

// ── Dial/accept lifetime acquisition (ROBUST successor to the e527abfe guard) ──
//
// e527abfe tried to keep the node alive across an async resolve/connect/accept by
// capturing `node->weak_from_this()`. That silently no-ops for TWO real node
// shapes:
//   (a) a virtual-inheritance diamond (bip110::pool::Node : virtual NodeImpl :
//       … : core::INetwork), where the enable_shared_from_this base was never
//       enrolled through the owning control block, and
//   (b) a unique_ptr/stack-owned node (the coin NodeP2P — the DOMINANT crasher),
//       which is not shared_ptr-managed at all.
// In both cases weak_from_this() is EMPTY → was_managed=false → the guard is a
// NO-OP → make_socket() runs dynamic_cast on a dangling node vtable → SEGV. The
// e527abfe KAT used a single-inheritance make_shared StubNode, so it never
// observed either failure.
//
// The robust replacement: the OWNER explicitly hands the Factory a
// shared_ptr<INetwork> (Factory::set_lifetime) sourced from the REAL owning
// control block — never derived from esft. The Factory stores it as a weak_ptr
// at rest (a stored strong ref to its own node would be a self-cycle/leak,
// because core::Client/Server are BASE subobjects of the node) and, for the
// duration of each async op, locks it and captures the resulting STRONG ref BY
// VALUE in the handler. A pending resolve/connect therefore keeps the node alive
// until the handler runs — make_socket/dynamic_cast can NEVER touch freed memory
// — and on ioc teardown the handler is destroyed, releasing the strong ref, so
// nothing leaks and make_socket never runs.
//
// acquire_lifetime centralises the "prefer explicit handle, else fall back to
// esft" decision so Client and Server stay in lockstep:
//   * has_lifetime=true  → node was registered via set_lifetime. `strong` is a
//     STRONG ref (null only if the node is ALREADY gone). was_managed=true.
//   * has_lifetime=false → legacy path. `strong` stays null; weak_out/was_managed
//     reproduce the prior esft behavior EXACTLY (Dash: real weak_from_this;
//     LTC/DOGE: empty → guard skipped → raw m_node). Byte-identical.
inline void acquire_lifetime(INetwork* raw,
                             const std::weak_ptr<INetwork>& lifetime, bool has_lifetime,
                             std::shared_ptr<INetwork>& strong,
                             std::weak_ptr<INetwork>& weak_out, bool& was_managed)
{
	if (has_lifetime)
	{
		strong      = lifetime.lock();   // STRONG ref — capture by value to pin the node
		weak_out    = lifetime;
		was_managed = true;
		return;
	}
	// Legacy: esft (Dash) or empty (LTC/DOGE) — prior behavior, unchanged.
	weak_out    = raw->weak_from_this();
	strong.reset();
	was_managed = (weak_out.lock() != nullptr);
}


// == #965 Phase-1: dual-stack (IPv6+IPv4) listener family selection ============
//
// The listener was hard-bound to tcp::v4() (this file, pre-#965), so a
// v6-primary or CGNAT/v4-scarce host -- where the local dashd is dual-stack and
// thrives -- starved c2pool with 0 inbound and a thin outbound peer set. This is
// SHARED by every coin lane, so one fix covers all of them.
//
// ListenFamily::Auto (default; byte-unchanged for v4-only hosts): prefer a
// single dual-stack IPv6 socket with v6_only(false) so it accepts native IPv6
// AND IPv4-mapped clients. If IPv6 is unavailable, OR the host forces v6-only
// (net.ipv6.bindv6only=1) -- which would SILENTLY drop IPv4 miners -- fall back
// to a plain IPv4 bind. V4/V6 pin the family (V6 accepts the host v6-only
// outcome). We READ BACK the effective v6_only after bind and report which
// families are actually bound -- never infer it (the #965 risk note).
enum class ListenFamily { Auto, V4, V6 };

struct ListenResult
{
    bool     ok          = false;  // acceptor is open + bound (caller then listen()s)
    bool     ipv6        = false;  // bound on an IPv6 socket
    bool     ipv4_mapped = false;  // dual-stack: that v6 socket also accepts IPv4
    uint16_t port        = 0;      // actual bound port (resolves an ephemeral :0)

    const char* families() const
    {
        if (!ok)   return "none";
        if (!ipv6) return "IPv4-only";
        return ipv4_mapped ? "IPv6+IPv4(dual-stack)" : "IPv6-only";
    }
};

// Bind `acc` to `port` per `family`. Never throws; on failure returns {ok=false}
// with `ec` set and the acceptor left CLOSED. On success `ec` is cleared and the
// acceptor is open+bound (the caller issues listen()).
inline ListenResult bind_listener(io::ip::tcp::acceptor& acc, uint16_t port,
                                  ListenFamily family, boost::system::error_code& ec)
{
    ListenResult r;
    auto reset = [&] { boost::system::error_code ignore; if (acc.is_open()) acc.close(ignore); };

    auto bind_v4 = [&]() -> bool {
        reset();
        io::ip::tcp::endpoint ep(io::ip::tcp::v4(), port);
        acc.open(ep.protocol(), ec);                              if (ec) return false;
        boost::system::error_code ig;
        acc.set_option(io::socket_base::reuse_address(true), ig); // best-effort
        acc.bind(ep, ec);                                         if (ec) { reset(); return false; }
        r = ListenResult{}; r.ok = true; r.ipv6 = false; r.ipv4_mapped = false;
        r.port = acc.local_endpoint().port();
        return true;
    };

    auto bind_v6 = [&](bool want_dual) -> bool {
        reset();
        io::ip::tcp::endpoint ep(io::ip::tcp::v6(), port);
        acc.open(ep.protocol(), ec);                              if (ec) return false;
        boost::system::error_code ig;
        acc.set_option(io::socket_base::reuse_address(true), ig); // best-effort
        acc.set_option(io::ip::v6_only(!want_dual), ig);          // request dual-stack
        acc.bind(ep, ec);                                         if (ec) { reset(); return false; }
        io::ip::v6_only v6only_opt;                               // read back ACTUAL state
        boost::system::error_code getec; acc.get_option(v6only_opt, getec);
        const bool v6only_effective = getec ? true : v6only_opt.value();
        r = ListenResult{}; r.ok = true; r.ipv6 = true;
        r.ipv4_mapped = want_dual && !v6only_effective;
        r.port = acc.local_endpoint().port();
        return true;
    };

    switch (family)
    {
    case ListenFamily::V4:
        bind_v4();
        break;
    case ListenFamily::V6:
        bind_v6(false);   // caller pinned pure IPv6
        break;
    case ListenFamily::Auto:
    default:
        if (bind_v6(true))
        {
            // Dual-stack requested but host forced v6-only -> IPv4 miners would
            // be dropped. Fall back to a plain IPv4 bind instead.
            if (!r.ipv4_mapped)
                bind_v4();
        }
        else
        {
            // No IPv6 at all -> v4-only host, historical byte-unchanged path.
            ec.clear();
            bind_v4();
        }
        break;
    }

    if (r.ok) ec.clear();
    return r;
}

// A listen host with its IPv6 brackets removed ("[::1]" -> "::1").
inline std::string strip_listen_host_brackets(const std::string& host)
{
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
        return host.substr(1, host.size() - 2);
    return host;
}

// "Every interface" for a [HOST:]PORT listen option: empty, "*", or ANY
// spelling of the unspecified address (0.0.0.0, ::, [::], ::0, 0:0:0:0:0:0:0:0,
// ...). A wildcard host keeps the bind_listener Auto path above, byte-unchanged.
inline bool is_wildcard_listen_host(const std::string& host)
{
    if (host.empty() || host == "*")
        return true;
    boost::system::error_code ec;
    const io::ip::address addr = io::ip::make_address(strip_listen_host_brackets(host), ec);
    return !ec && addr.is_unspecified();
}

// Bind `acc` to ONE local address (a numeric IPv4 or IPv6 literal; brackets
// around an IPv6 literal are accepted) and `port`. Only that address accepts
// connections: a 127.0.0.1 listener is not reachable on the host's LAN
// address. An IPv6 address is bound v6-only (no IPv4-mapped traffic).
// Never throws. On failure returns {ok=false} with `ec` set: a hostname and an
// unspecified (wildcard) address are refused with invalid_argument (give a
// numeric address; a wildcard goes through bind_listener). The acceptor is
// closed again only if THIS call opened it; one that was already open is left
// as it was. On success `ec` is cleared and the acceptor is open+bound (the
// caller issues listen()).
inline ListenResult bind_listener_at(io::ip::tcp::acceptor& acc, const std::string& host,
                                     uint16_t port, boost::system::error_code& ec)
{
    ListenResult r;
    const io::ip::address addr = io::ip::make_address(strip_listen_host_brackets(host), ec);
    if (ec) return r;
    if (addr.is_unspecified()) {
        ec = boost::system::errc::make_error_code(boost::system::errc::invalid_argument);
        return r;
    }
    const io::ip::tcp::endpoint ep(addr, port);
    acc.open(ep.protocol(), ec);
    if (ec) return r;
    boost::system::error_code ig;
    acc.set_option(io::socket_base::reuse_address(true), ig);   // best-effort
    if (addr.is_v6())
        acc.set_option(io::ip::v6_only(true), ig);
    acc.bind(ep, ec);
    if (ec) {
        boost::system::error_code ignore;
        acc.close(ignore);
        return r;
    }
    r.ok = true;
    r.ipv6 = addr.is_v6();
    r.ipv4_mapped = false;
    r.port = acc.local_endpoint().port();
    ec.clear();
    return r;
}


class Server
{
private:
	INetwork* m_node;
	std::optional<io::ip::tcp::acceptor> m_acceptor;
	// After a failed accept the next one waits (core/accept_backoff.hpp); the
	// listener keeps accepting once descriptors are free again.
	AcceptBackoff m_accept_backoff;
	std::optional<io::steady_timer> m_accept_retry;

	// Explicit lifetime handle registered by the owner via Factory::set_lifetime.
	// weak_ptr at rest (self-cycle-free); locked into a strong ref per async op.
	std::weak_ptr<INetwork> m_lifetime;
	bool m_has_lifetime{false};

	// Given to every accepted socket (Socket::set_max_message_length).
	uint32_t m_max_message_length{Socket::DEFAULT_MAX_MESSAGE_LENGTH};

protected:
	void accept()
    {
        // ROBUST lifetime: prefer the explicit handle (set_lifetime), else fall
        // back to esft exactly as before. `strong`, when non-null, keeps the node
        // alive for the whole handler — make_socket()'s dynamic_cast can never
        // touch a freed node.
        std::shared_ptr<INetwork> strong;
        std::weak_ptr<INetwork> weak_node;
        bool was_managed;
        acquire_lifetime(m_node, m_lifetime, m_has_lifetime, strong, weak_node, was_managed);
        m_acceptor->async_accept(
			[this, strong, weak_node, was_managed](boost::system::error_code ec, io::ip::tcp::socket io_socket)
			{
				// The listener was closed (shutdown): stop accepting.
				if (ec == io::error::operation_aborted)
					return;
				// strong (explicit-managed) pins the node; else re-lock esft.
				// Before anything touches this Server: the node may be gone.
				std::shared_ptr<INetwork> strong_node = strong ? strong : weak_node.lock();
				if (was_managed && !strong_node) return;  // node destroyed mid-flight
				if (ec)
				{
					if (!m_acceptor || !m_acceptor->is_open())
						return;
					// Any other failure (EMFILE: out of descriptors) is retried
					// after a wait, not dropped: a listener that stopped here stayed
					// deaf until a restart. The retry is armed before the report
					// (a log sink that throws must not leave the listener deaf);
					// reported at most once a minute.
					const auto f = m_accept_backoff.on_failed(AcceptBackoff::clock::now());
					if (m_accept_retry) {
						m_accept_retry->expires_after(f.delay);
						m_accept_retry->async_wait([this, strong, weak_node, was_managed](boost::system::error_code wait_ec)
						{
							if (wait_ec) return;   // cancelled: the Server is gone or closing
							std::shared_ptr<INetwork> alive = strong ? strong : weak_node.lock();
							if (was_managed && !alive) return;
							if (m_acceptor && m_acceptor->is_open())
								accept();
						});
					}
					if (f.report) {
						boost::system::error_code ep_ec;
						const auto ep = m_acceptor->local_endpoint(ep_ec);
						LOG_ERROR << "listen error on port " << (ep_ec ? 0 : ep.port()) << ": " << ec.message()
						          << (f.unreported ? " (" + std::to_string(f.unreported) + " more since the last report)" : std::string())
						          << "; next accept in " << f.delay.count() << " ms";
					}
					return;
				}
				if (const uint64_t n = m_accept_backoff.on_accepted()) {
					boost::system::error_code ep_ec;
					const auto ep = m_acceptor->local_endpoint(ep_ec);
					LOG_INFO << "listen on port " << (ep_ec ? 0 : ep.port()) << ": accepting again after "
					         << n << " failed accept(s)";
				}
				INetwork* node_ptr = strong_node ? strong_node.get() : m_node;

				auto tcp_socket = std::make_unique<io::ip::tcp::socket>(std::move(io_socket));
				auto socket = core::make_socket(std::move(tcp_socket), core::connection_type::incoming, node_ptr);
				socket->set_max_message_length(m_max_message_length);
				socket->init();
				if (socket->status()) {
					node_ptr->connected(socket);
				}

				accept();
			}
		);
    }

public:
	// Register the owner's shared_ptr<INetwork> control block. Called via
	// Factory::set_lifetime BEFORE any listen()/connect() so every async op sees
	// a real, lockable handle regardless of enable_shared_from_this enrollment.
	void register_lifetime(const std::shared_ptr<INetwork>& self)
	{
		m_lifetime    = self;
		m_has_lifetime = (self != nullptr);
	}

	// See Client::lifetime_locked — same contract for the inbound (accept) path.
	bool lifetime_locked() const { return m_has_lifetime && m_lifetime.lock() != nullptr; }

	// The payload length cap of every socket accepted from here on (default
	// Socket::DEFAULT_MAX_MESSAGE_LENGTH). Call before listen().
	void set_max_message_length(uint32_t n) { m_max_message_length = n; }
	uint32_t max_message_length() const { return m_max_message_length; }

	Server(io::io_context* context, INetwork* node, const std::string& /*label*/ = "")
		: m_node(node)
	{
		// Rig-free / test construction (context == nullptr, e.g. a default-
		// constructed BaseNode used for share-admit unit tests) leaves the
		// acceptor unengaged so no null io_context is dereferenced. listen()
		// is only valid once a real io_context has been wired in.
		if (context) {
			m_acceptor.emplace(*context);
			m_accept_retry.emplace(*context);
		}
	}

	void listen(auto listen_port, ListenFamily family = ListenFamily::Auto)
    {
        if (!m_acceptor)
        {
            LOG_ERROR << "listen() called on a context-less Server";
            return;
        }

        boost::system::error_code ec;
        const ListenResult r = bind_listener(*m_acceptor,
                                              static_cast<uint16_t>(listen_port), family, ec);
        if (!r.ok)
        {
            LOG_ERROR << "listen() failed to bind port " << listen_port
                      << ": " << ec.message();
            return;
        }

        m_acceptor->listen();
        accept();

        LOG_INFO << "Factory listening on port " << r.port
                 << " [" << r.families() << "]";
    }

    /// Listen on ONE local address (bind_listener_at). For a wildcard host use
    /// listen(port). Returns false, with the reason logged, when nothing was
    /// bound (not a numeric address, address not on this host, port in use),
    /// so a caller that was asked for a specific address can fail loudly
    /// instead of silently listening somewhere else.
    bool listen_on(const std::string& host, uint16_t listen_port)
    {
        if (!m_acceptor)
        {
            LOG_ERROR << "listen_on() called on a context-less Server";
            return false;
        }
        boost::system::error_code ec;
        const ListenResult r = bind_listener_at(*m_acceptor, host, listen_port, ec);
        if (!r.ok)
        {
            LOG_ERROR << "listen_on() failed to bind " << host << ":" << listen_port
                      << ": " << ec.message();
            return false;
        }
        m_acceptor->listen();
        accept();
        LOG_INFO << "Factory listening on " << host << " port " << r.port
                 << " [" << r.families() << "]";
        return true;
    }

	uint16_t listen_port() const { return m_acceptor->local_endpoint().port(); }
	const AcceptBackoff& accept_backoff() const { return m_accept_backoff; }

	/// Canonical p2p.py:110 — `if self.node.serverfactory.listen_port is not None`.
	///
	/// listen_port() above is only valid on a node that actually listens: it
	/// dereferences the optional acceptor unconditionally (empty for the
	/// rig-free `Server(nullptr, ...)` construction used by the KAT targets)
	/// and calls local_endpoint() on it, which THROWS boost::system::system_error
	/// (bad_descriptor) when the acceptor was never opened. c2pool has a real
	/// non-listening mode — DASH's `--connect` suppresses the inbound listener
	/// (src/c2pool/main_dash.cpp:566) — so an advertisement path that needs our
	/// listen port must be able to ask "are we listening at all?" without
	/// throwing. That is exactly the question canonical asks before deciding
	/// whether to advertise, and this is the accessor that answers it.
	///
	/// Additive: listen_port() is untouched, so no existing caller changes.
	std::optional<uint16_t> listen_port_or_none() const noexcept
	{
		if (!m_acceptor || !m_acceptor->is_open())
			return std::nullopt;

		boost::system::error_code ec;
		const auto ep = m_acceptor->local_endpoint(ec);
		if (ec)
			return std::nullopt;

		return ep.port();
	}
};

class Client
{
private:
	INetwork* m_node;
	io::io_context* m_context;
    std::optional<io::ip::tcp::resolver> m_resolver;
    std::string m_label = "Net";  // chain/protocol label for log messages

	// Explicit lifetime handle registered by the owner via Factory::set_lifetime.
	// weak_ptr at rest; locked into a strong ref per async op. See acquire_lifetime.
	std::weak_ptr<INetwork> m_lifetime;
	bool m_has_lifetime{false};

	// Given to every dialled socket (Socket::set_max_message_length).
	uint32_t m_max_message_length{Socket::DEFAULT_MAX_MESSAGE_LENGTH};

	// strong / weak_node / was_managed are CAPTURED BY resolve() while the node
	// was provably alive (before async_resolve) and threaded through here. Do NOT
	// re-derive them by dereferencing m_node: on the dial-teardown race m_node may
	// already be dangling. When `strong` is non-null (explicit set_lifetime path)
	// it PINS the node across this whole call and its async_connect handler.
	void connect_socket(std::vector<io::ip::tcp::endpoint> endpoints, NetService addr,
	                    std::shared_ptr<INetwork> strong, std::weak_ptr<INetwork> weak_node,
	                    bool was_managed)
	{
		// ROBUST UAF fix (successor to e527abfe): guard node liveness BEFORE
		// make_socket(). make_socket() does dynamic_cast<ICommunicator*>(node) /
		// dynamic_cast<INetwork*>(node) (socket.hpp) which read the node's vtable
		// — if the owning node was destroyed while the async resolve was in
		// flight (e.g. ioc.stop() during teardown, or a start_p2p() redial that
		// frees the prior NodeP2P), that dereferences freed memory → SEGV.
		//
		// For an explicitly-registered node `strong` is non-null and PINS the
		// node for the whole scope below AND for the async_connect handler
		// (captured by value) — make_socket therefore always runs on a LIVE node.
		// For a legacy esft-managed node we re-lock; for a legacy unmanaged node
		// (was_managed=false) the guard is skipped and we use raw m_node, exactly
		// as before.
		std::shared_ptr<INetwork> guard_node = strong ? strong : weak_node.lock();
		if (was_managed && !guard_node)
			return;
		INetwork* live_node = guard_node ? guard_node.get() : m_node;

		auto tcp_socket = std::make_unique<io::ip::tcp::socket>(*m_context);
		auto socket = core::make_socket(std::move(tcp_socket), core::connection_type::outgoing, live_node);
		socket->set_max_message_length(m_max_message_length);

		// Every attempt has a connect deadline; in a mixed A+AAAA list every
		// attempt but the last also has the shorter family-fallback deadline so a
		// hung family falls through to the other (core/dial.hpp).
		const bool mixed = core::is_mixed_family(endpoints);
		core::dial_endpoints(*socket->raw(), std::move(endpoints),
			core::DialTimeouts{}, m_label,
			[this, strong, weak_node, was_managed, mixed, addr, socket = socket]
			(const auto& ec, boost::asio::ip::tcp::endpoint ep)
			{
				if (ec)
				{
					if (ec != boost::system::errc::operation_canceled)
					{
						LOG_TRACE << "[" << m_label << "] Connection failed: " << ec.message();
						// #940: feed the dial failure back to the node so a scored
						// peer manager can penalise the dead target (attempt++/
						// backoff) instead of re-selecting it forever. Same
						// lifetime guard as the success path below.
						// UAF FIX (btc.voidbind SEGV, 2026-09-22): the #940 feedback is a
						// SOFT scoring signal, so it must NEVER fall back to a raw m_node.
						// connect_failed fires during teardown/redial -- the exact window a
						// legacy node is freed -- and a freed pointer is non-null, so any
						// m_node null-check passes and dereferences freed memory. Route
						// through the SAME live-handle discipline as the connected() success
						// path: score ONLY through a pinned/relocked strong_node; if we hold
						// no live handle, drop the soft signal rather than touch m_node.
						std::shared_ptr<INetwork> strong_node = strong ? strong : weak_node.lock();
						if (strong_node)
							strong_node->connect_failed(addr);
					}
					else
						LOG_DEBUG_COIND << "Factory::Client::connect_socket canceled";
					return;
				}

				// strong (explicit-managed) pins the node; else re-lock esft. The
				// resulting strong_node keeps the INetwork alive for the duration
				// of the connected() dispatch below.
				std::shared_ptr<INetwork> strong_node = strong ? strong : weak_node.lock();
				if (was_managed && !strong_node) return;  // node destroyed mid-flight
				INetwork* node_ptr = strong_node ? strong_node.get() : m_node;

				// #965 Phase-3: remember which family won so the next dial to this
				// name leads with it. Only for a real choice (mixed list); a
				// single-family dial writes no new state.
				if (mixed)
					core::record_dial_family(addr.address(), core::dial_family_of(ep.address()));

				LOG_TRACE << "[" << m_label << "] Handshake with " << ep.address() << ":" << ep.port();
				// Tell the node which of its dials this is: for a HOST:PORT
				// name the socket's own address is whichever endpoint won.
				socket->set_dial_target(addr);
				socket->init();

				node_ptr->connected(socket);
			}
		);
	}

	void resolve(const NetService& addr)
	{
		// ROBUST lifetime acquisition: prefer the explicit handle (set_lifetime),
		// else fall back to esft exactly as before. When has_lifetime is set,
		// `strong` PINS the node across the async_resolve handler (captured by
		// value) so the chained connect_socket() — and make_socket()'s
		// dynamic_cast — can never run on a freed node. Legacy nodes reproduce
		// the prior weak_from_this behavior byte-for-byte.
		std::shared_ptr<INetwork> strong;
		std::weak_ptr<INetwork> weak_node;
		bool was_managed;
		acquire_lifetime(m_node, m_lifetime, m_has_lifetime, strong, weak_node, was_managed);
		// Explicit-managed node already gone before we even started: nothing to dial.
		if (m_has_lifetime && !strong)
			return;
		if (!m_resolver)
		{
			LOG_ERROR << "resolve() called on a context-less Client";
			return;
		}
		m_resolver->async_resolve(addr.address(), addr.port_str(),
			[this, strong, weak_node, was_managed, addr = addr](const auto& ec, auto endpoints)
			{
				if (ec)
				{
					if (ec != boost::system::errc::operation_canceled)
					{
						LOG_TRACE << "[" << m_label << "] DNS resolve failed: " << ec.message();
						// #940: a resolve failure is also a dial failure — report
						// it so the target is scored (same lifetime guard).
						// UAF FIX (btc.voidbind SEGV, 2026-09-22): the #940 feedback is a
						// SOFT scoring signal, so it must NEVER fall back to a raw m_node.
						// connect_failed fires during teardown/redial -- the exact window a
						// legacy node is freed -- and a freed pointer is non-null, so any
						// m_node null-check passes and dereferences freed memory. Route
						// through the SAME live-handle discipline as the connected() success
						// path: score ONLY through a pinned/relocked strong_node; if we hold
						// no live handle, drop the soft signal rather than touch m_node.
						std::shared_ptr<INetwork> strong_node = strong ? strong : weak_node.lock();
						if (strong_node)
							strong_node->connect_failed(addr);
					}
					else
						LOG_DEBUG_OTHER << "Factory::Client::resolve canceled";
					return;
				}

				// #910: this is the ONE resolver in the outbound path, and it
				// has just produced the answer the serializer needs. Memoise
				// the A record against the configured host string so an
				// `--addnode rov.p2p-spb.xyz:8999` seed is advertised to peers
				// by its real address instead of being rewritten to 127.0.0.1
				// in NetAddress::Write_IPV4. No second lookup is introduced,
				// so the two paths cannot disagree; the memo is skipped
				// automatically when the host is already a literal.
				for (const auto& entry : endpoints)
				{
					if (entry.endpoint().address().is_v4())
					{
						core::record_resolved_host(addr.address(),
							entry.endpoint().address().to_string());
						break;
					}
				}

				// Liveness re-check before chaining connect_socket. For the
				// explicit-managed path `strong` is held by value here, so the
				// node is provably alive; for a legacy esft node, an expired
				// weak_ptr means it was destroyed — skip to avoid the UAF on
				// m_node->connected(socket) inside connect_socket().
				if (was_managed && !(strong || !weak_node.expired())) return;

				// Thread the alive-captured strong/weak_node/was_managed into
				// connect_socket so its pre-make_socket guard uses THIS liveness
				// proof (it must not re-derive from a possibly-dangling m_node).
				//
				// #965 Phase-3: the resolver already returns A AND AAAA (AF_UNSPEC);
				// order them A/AAAA-interleaved, led by the family that last worked
				// for this host. Single-family lists come back unchanged.
				std::vector<io::ip::tcp::endpoint> ordered;
				for (const auto& entry : endpoints)
					ordered.push_back(entry.endpoint());
				ordered = core::order_dial_endpoints(std::move(ordered),
					core::preferred_dial_family(addr.address()));
				connect_socket(std::move(ordered), addr, strong, weak_node, was_managed);
			}
		);
	}

public:
	// Register the owner's shared_ptr<INetwork> control block. Called via
	// Factory::set_lifetime BEFORE any connect() so every async op sees a real,
	// lockable handle regardless of enable_shared_from_this enrollment.
	void register_lifetime(const std::shared_ptr<INetwork>& self)
	{
		m_lifetime    = self;
		m_has_lifetime = (self != nullptr);
	}

	// True iff an explicit lifetime handle was registered AND still locks —
	// i.e. the strong-ref dial guard is genuinely armed for this node. Used by
	// the flag-ON runtime assertion so a control block that fails to register
	// fails LOUDLY in CI/soak instead of SEGV'ing in prod.
	bool lifetime_locked() const { return m_has_lifetime && m_lifetime.lock() != nullptr; }

	// The payload length cap of every socket dialled from here on (default
	// Socket::DEFAULT_MAX_MESSAGE_LENGTH). Call before connect().
	void set_max_message_length(uint32_t n) { m_max_message_length = n; }
	uint32_t max_message_length() const { return m_max_message_length; }

	Client(io::io_context* context, INetwork* node, const std::string& label = "Net")
		: m_node(node), m_context(context), m_label(label)
	{
		// Rig-free / test construction (context == nullptr) defers the resolver
		// so no null io_context is dereferenced; resolve()/connect() are only
		// valid once a real io_context has been wired in.
		if (context)
			m_resolver.emplace(*context);
	}

	void connect(NetService addr)
	{
		LOG_DEBUG_OTHER << "Factory::Client try to resolve: " << addr.to_string();
		resolve(addr);
	}
};

template<typename T>
concept FactoryComponent = std::is_same_v<Server, T> || std::is_same_v<Client, T>;

template <FactoryComponent...Components> 
class Factory : public Components...
{
	io::io_context* m_context;
	INetwork* m_node;
	
public:
	Factory(io::io_context* context, INetwork* node, const std::string& label = "Net")
		: m_context(context), m_node(node), Components(context, node, label)...
	{

	}

	// Register the owning shared_ptr<INetwork> control block with EVERY Factory
	// component (Client and/or Server), so their async dial/accept handlers can
	// pin the node with a strong ref for the op's duration. MUST be called by the
	// owner immediately after the node is constructed and BEFORE connect()/listen()
	// — this is the robust, esft-independent successor to the e527abfe guard.
	void set_lifetime(const std::shared_ptr<core::INetwork>& self)
	{
		(Components::register_lifetime(self), ...);
	}

	// True iff every component has an explicit, currently-lockable lifetime handle.
	// Drives the flag-ON runtime assertion (fail loud, not SEGV).
	bool lifetime_armed() const
	{
		return (Components::lifetime_locked() && ...);
	}

	// The payload length cap of every socket this node dials or accepts from
	// here on, applied to EVERY component (Client and/or Server). Default
	// Socket::DEFAULT_MAX_MESSAGE_LENGTH; call before connect()/listen().
	// There is no Factory-level getter: each component keeps its own value
	// (equal after this call), so read it per component, e.g.
	// Server::max_message_length() / Client::max_message_length(), or on the
	// socket itself (Socket::max_message_length()).
	void set_max_message_length(uint32_t n)
	{
		(Components::set_max_message_length(n), ...);
	}
};

} // namespace core