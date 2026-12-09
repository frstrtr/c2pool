// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// m_known_txs across threads. The remember_tx handlers insert into m_known_txs
// on the IO thread; reconstruct_won_block reads it on the compute thread
// (think() -> attempt_verify -> m_on_block_found) to gather a won block's
// other txs. Both sides take m_known_txs_mutex, and so does the cap eviction;
// reconstruct copies the bodies before it lets go.
//
//   [1] race: one thread drives the real remember_tx handler (bch::Legacy,
//       bch::Actual) with fresh txs while another calls reconstruct_won_block
//       on a v33 share whose refs name known txs (the last ref is never known,
//       so every call ends after the lookup, before the gentx build). Built
//       with -fsanitize=thread this is red on the unlocked code (a data race
//       on the map) and clean with the lock. In any build it checks that every
//       insert landed and that the recency sidecar matches the map.
//   [2] source pins: reconstruct's lookup sits inside the lock and copies
//       the bodies; both handlers insert under the lock, and every handler
//       lookup (shares, remember_tx's hash-only path) runs under it, since
//       the compute thread's eviction erases; the eviction runs under it.
//
// HARNESS: plain main()/CHECK; run_known_txs_reconstruct_race_checks() rides
// the already-allowlisted bch_embedded_block_broadcast_test executable, which
// compiles the real node.cpp and protocol TUs.
// ---------------------------------------------------------------------------
#include <impl/bch/node.hpp>
#include <impl/bch/messages.hpp>
#include <impl/bch/share.hpp>
#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/socket.hpp>
#include <boost/asio.hpp>
#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef BCH_NODE_HPP_SRC
#error "BCH_NODE_HPP_SRC must be defined (path of impl/bch/node.hpp)"
#endif
#ifndef BCH_NODE_SRC
#error "BCH_NODE_SRC must be defined (path of impl/bch/node.cpp)"
#endif
#ifndef BCH_PROTOCOL_ACTUAL_SRC
#error "BCH_PROTOCOL_ACTUAL_SRC must be defined (path of impl/bch/protocol_actual.cpp)"
#endif
#ifndef BCH_PROTOCOL_LEGACY_SRC
#error "BCH_PROTOCOL_LEGACY_SRC must be defined (path of impl/bch/protocol_legacy.cpp)"
#endif

namespace {

using boost::asio::ip::tcp;

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

constexpr std::size_t kKnownRefs = 64;   // refs the won share names, all known
constexpr std::size_t kBatches = 120;    // remember_tx messages during the race
constexpr std::size_t kPerBatch = 25;    // fresh txs per message
constexpr std::size_t kMaxCalls = 300;   // bounds reconstruct's log lines

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{
            std::byte{0xe3}, std::byte{0xe1}, std::byte{0xf3}, std::byte{0xe8}};
        return p;
    }
};

struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    bch::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<bch::NodeImpl::peer_t>(sock);
    }
};

// The real handlers of `Proto`; close_connection is recorded, not executed.
template <typename Proto>
class RaceProbe : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    void close_connection(const NetService&) override { ++closed; }

    // A v33 share (the version that carries tx refs) naming `hashes`, at the
    // head of an otherwise empty chain.
    void add_won_share(const uint256& share_hash, const std::vector<uint256>& hashes)
    {
        auto* sh = new bch::NewShare();
        sh->m_hash = share_hash;
        sh->m_prev_hash.SetNull();
        sh->m_desired_version = 33;
        sh->m_bits = 0x1e0fffff;
        sh->m_max_bits = 0x1e0fffff;
        sh->m_tx_info.m_new_transaction_hashes = hashes;
        for (std::size_t i = 0; i < hashes.size(); ++i)
            sh->m_tx_info.m_transaction_hash_refs.emplace_back(0, i);
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
    }
    // Read after both threads have joined.
    std::size_t known_count() const { return this->m_known_txs.size(); }
    std::size_t order_count() const { return this->m_known_txs_order.size(); }
    bool knows(const uint256& h) const { return this->m_known_txs.contains(h); }

    int closed = 0;
};

class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-ktxrace-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    ~PrivateDataDir()
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

struct Tx
{
    bch::coin::MutableTransaction mtx;
    uint256 hash;
};

// A small distinct tx (~60 bytes packed): thousands stay far under the
// 25,000,000-byte per-peer remembered cap.
Tx make_tx(uint32_t seq)
{
    bch::coin::MutableTransaction mtx;
    mtx.version = 2;
    mtx.locktime = seq;
    bch::coin::TxIn in;
    in.prevout.hash = uint256();
    in.prevout.index = seq;
    in.sequence = 0xffffffff;
    mtx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = 1;
    const std::vector<unsigned char> script{0x6a};
    out.scriptPubKey = OPScript(script.data(), script.data() + script.size());
    mtx.vout.push_back(out);
    auto packed = pack(mtx);
    return Tx{mtx, Hash(packed.get_span())};
}

std::vector<Tx> make_txs(uint32_t first, std::size_t n)
{
    std::vector<Tx> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(make_tx(first + static_cast<uint32_t>(i)));
    return out;
}

std::unique_ptr<bch::message_remember_tx> remember_bodies(const std::vector<Tx>& txs,
                                                          std::size_t b, std::size_t e)
{
    auto m = std::make_unique<bch::message_remember_tx>();
    for (std::size_t i = b; i < e; ++i)
        m->m_txs.push_back(txs[i].mtx);
    return m;
}

// [1]
template <typename Proto>
void RememberTxAndReconstructRunConcurrently()
{
    PrivateDataDir dir;
    RaceProbe<Proto> node;
    SocketPeer p;

    // The won share's refs: kKnownRefs known txs, then one never sent, so every
    // reconstruct ends after the lookup with nullopt and never builds a gentx.
    const auto known = make_txs(1'000'000, kKnownRefs);
    const auto unknown = make_tx(2'000'000);
    node.handle(remember_bodies(known, 0, known.size()), p.peer);
    REQUIRE(node.closed == 0, "harness: the known txs are under the cap");
    std::vector<uint256> refs;
    for (const auto& t : known)
        refs.push_back(t.hash);
    refs.push_back(unknown.hash);
    const uint256 won = uint256S("00000000000000000000000000000000000000000000000000000000000b1c33");
    node.add_won_share(won, refs);

    const auto fresh = make_txs(3'000'000, kBatches * kPerBatch);

    std::atomic<bool> go{false};
    std::atomic<bool> done{false};
    std::atomic<std::size_t> calls{0};
    std::atomic<std::size_t> built{0};
    std::atomic<std::size_t> threw{0};
    std::thread compute([&] {
        while (!go.load(std::memory_order_acquire)) {}
        do {
            try {
                if (node.reconstruct_won_block(won))
                    built.fetch_add(1, std::memory_order_relaxed);
            } catch (const std::exception&) {
                threw.fetch_add(1, std::memory_order_relaxed);
            }
            calls.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::yield();
        } while (!done.load(std::memory_order_acquire) && calls.load() < kMaxCalls);
    });

    go.store(true, std::memory_order_release);
    for (std::size_t b = 0; b < kBatches; ++b)
        node.handle(remember_bodies(fresh, b * kPerBatch, (b + 1) * kPerBatch), p.peer);
    done.store(true, std::memory_order_release);
    compute.join();

    CHECK(node.closed == 0, "no peer is disconnected");
    CHECK(calls.load() > 0, "reconstruct ran during the inserts");
    CHECK(built.load() == 0, "a ref is never known, so no block is built");
    CHECK(threw.load() == 0, "reconstruct returns nullopt, it does not throw");
    CHECK(node.known_count() == kKnownRefs + fresh.size(), "every insert landed");
    CHECK(node.order_count() == node.known_count(), "the recency sidecar matches the map");
    CHECK(!node.knows(unknown.hash), "the unsent tx stays unknown");
    for (std::size_t i = 0; i < fresh.size(); i += 97)
        CHECK(node.knows(fresh[i].hash), "fresh tx " << i);
}

// ---- [2] source pins ------------------------------------------------------

std::string read_file(const char* path)
{
    std::ifstream in(path);
    CHECK(in.good(), "open " << path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string body_from(const std::string& src, const std::string& head)
{
    const auto at = src.find(head);
    if (at == std::string::npos)
        return {};
    const auto open = src.find('{', at);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{') ++depth;
        else if (src[i] == '}' && --depth == 0)
            return src.substr(at, i + 1 - at);
    }
    return {};
}

// The position of the '}' that closes the block a lock at `lock` is declared
// in (npos if none).
std::size_t lock_scope_end(const std::string& body, std::size_t lock)
{
    int depth = 0;
    for (std::size_t i = lock; i < body.size(); ++i) {
        if (body[i] == '{') ++depth;
        else if (body[i] == '}' && --depth < 0)
            return i;
    }
    return std::string::npos;
}

// The use at `use` lies after some `lock_line` and before the '}' that closes
// the block that lock is declared in.
bool locked_at(const std::string& body, const std::string& lock_line, std::size_t use)
{
    for (auto lock = body.find(lock_line); lock != std::string::npos && lock < use;
         lock = body.find(lock_line, lock + 1)) {
        const auto end = lock_scope_end(body, lock);
        if (end != std::string::npos && use < end)
            return true;
    }
    return false;
}

// The first `inner` in `body` is under the lock.
bool inside_locked_block(const std::string& body, const std::string& lock_line,
                         const std::string& inner)
{
    const auto use = body.find(inner);
    return use != std::string::npos && locked_at(body, lock_line, use);
}

// Every `inner` in `body` is under the lock; `count` receives how many.
bool every_use_locked(const std::string& body, const std::string& lock_line,
                      const std::string& inner, std::size_t& count)
{
    count = 0;
    bool all = true;
    for (auto use = body.find(inner); use != std::string::npos; use = body.find(inner, use + 1)) {
        ++count;
        all = all && locked_at(body, lock_line, use);
    }
    return all && count > 0;
}

const std::string kLock = "std::lock_guard<std::mutex> known_lk(m_known_txs_mutex);";

void ReconstructLooksUpUnderTheLockAndCopies()
{
    const auto src = read_file(BCH_NODE_HPP_SRC);
    REQUIRE(src.find("std::mutex m_known_txs_mutex;") != std::string::npos,
            "node.hpp declares m_known_txs_mutex");
    const auto body = body_from(src, "reconstruct_won_block(const uint256& share_hash)");
    REQUIRE(!body.empty(), "reconstruct_won_block found");
    CHECK(inside_locked_block(body, kLock, "m_known_txs.find(th)"),
          "the m_known_txs lookup runs under m_known_txs_mutex");
    CHECK(inside_locked_block(body, kLock, "other_tx_bodies.push_back(it->second);"),
          "the bodies are copied under the lock");
    CHECK(body.find("&it->second") == std::string::npos,
          "no pointer into m_known_txs outlives the lock");
    const auto first_find = body.find("m_known_txs.find(");
    CHECK(first_find != std::string::npos
              && body.find("m_known_txs.find(", first_find + 1) == std::string::npos,
          "one lookup site in reconstruct_won_block");
}

void HandlersInsertUnderTheLock()
{
    for (const char* path : {BCH_PROTOCOL_ACTUAL_SRC, BCH_PROTOCOL_LEGACY_SRC}) {
        const auto src = read_file(path);
        // Every lookup in the handlers (shares, and remember_tx's hash-only
        // path) is under the lock: the compute thread's eviction erases.
        std::size_t finds = 0;
        CHECK(every_use_locked(src, kLock, "m_known_txs.find(", finds),
              path << ": every m_known_txs lookup runs under m_known_txs_mutex");
        CHECK(finds == 2, path << ": the shares and remember_tx lookups (" << finds << ")");
        const auto shares = body_from(src, "::HANDLER(shares)");
        REQUIRE(!shares.empty(), "HANDLER(shares) found in " << path);
        CHECK(inside_locked_block(shares, kLock, "txs.emplace_back(it->second);"),
              path << ": the shares handler copies the body under the lock");
        const auto body = body_from(src, "::HANDLER(remember_tx)");
        REQUIRE(!body.empty(), "HANDLER(remember_tx) found in " << path);
        CHECK(inside_locked_block(body, kLock, "m_known_txs.emplace(tx_hash"),
              path << ": the insert runs under m_known_txs_mutex");
        CHECK(inside_locked_block(body, kLock, "m_known_txs_order.push_back(tx_hash)"),
              path << ": the recency push runs under m_known_txs_mutex");
        const auto first = src.find("m_known_txs.emplace(");
        CHECK(first != std::string::npos
                  && src.find("m_known_txs.emplace(", first + 1) == std::string::npos,
              path << ": one insert site");
    }
}

void EvictionRunsUnderTheLock()
{
    const auto src = read_file(BCH_NODE_SRC);
    const auto at = src.find("core::evict_known_txs_to_cap(m_known_txs");
    REQUIRE(at != std::string::npos, "node.cpp evicts");
    CHECK(src.find("core::evict_known_txs_to_cap(m_known_txs", at + 1) == std::string::npos,
          "one eviction site");
    // The nearest '{' before the call opens the locked block.
    const auto open = src.rfind('{', at);
    REQUIRE(open != std::string::npos, "eviction block");
    const auto block = body_from(src.substr(open), "{");
    CHECK(inside_locked_block(block, kLock, "core::evict_known_txs_to_cap(m_known_txs"),
          "the eviction runs under m_known_txs_mutex");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: exception: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << (g_case_failures ? "[FAIL] " : "[OK] ") << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_known_txs_reconstruct_race_checks()
{
    g_failures = 0;
    run_case("Legacy.RememberTxAndReconstructRunConcurrently",
             RememberTxAndReconstructRunConcurrently<bch::Legacy>);
    run_case("Actual.RememberTxAndReconstructRunConcurrently",
             RememberTxAndReconstructRunConcurrently<bch::Actual>);
    run_case("ReconstructLooksUpUnderTheLockAndCopies", ReconstructLooksUpUnderTheLockAndCopies);
    run_case("HandlersInsertUnderTheLock", HandlersInsertUnderTheLock);
    run_case("EvictionRunsUnderTheLock", EvictionRunsUnderTheLock);
    if (g_failures == 0)
        std::cout << "known_txs_reconstruct_race: ALL PASS\n";
    else
        std::cerr << "known_txs_reconstruct_race: " << g_failures << " FAILURE(S)\n";
    return g_failures;
}
