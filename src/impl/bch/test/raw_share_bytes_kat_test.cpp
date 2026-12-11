// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Raw share bytes follow chain membership and verification (node.hpp
// wire_chain_hooks, node.cpp processing_shares_phase2 and clean_tracker 5b).
//
// A share's original wire bytes are a relay convenience: send_shares and the
// LevelDB persist path fall back to pack(share) on a miss. They live in two
// maps on the node:
//   m_raw_share_pending  an adopted share (phase 2, after the dup test and
//                        m_tracker.add), not yet verified;
//   m_raw_share_cache    a share verify_share() accepted, moved from pending
//                        by the m_on_share_verified hook.
// The chain's on_removed hook erases both; a verify_share() refusal erases the
// pending bytes. A share the chain does not adopt keeps nothing.
//
// Cases (a real bch::NodeImpl through bch::Legacy, default-constructed: no
// io_context, no LevelDB; the think slot is held so run_think() returns at
// once, as on a node whose compute thread is busy):
//   [1] an adopted share's bytes wait in pending; the cache stays empty
//   [2] a duplicate (same hash, new allocation, other bytes) changes neither map
//   [3] a share whose phase-1 verification failed (null hash) leaves no entry
//   [4] adopted, then removed before verification: pending is empty
//   [5] adopted, then refused by verify_share(): pending is empty while the
//       share is still in the chain, and the cache never had it
//   [6] verification moves the bytes from pending to the cache
//   [7] verified, removed, then the same share ingested again: the cache does
//       not grow (the bytes wait in pending again)
//   [8] the cache is filled in one place, the verified hook, and attempt_verify
//       fires that hook only after verify_share() returned (source pins)
//   [9] the target checks come first: a real public share (fixture
//       v35_real_share/tip_share.hex) sent through the REAL phase 1
//       (share_init_verify with the PoW check, on the verify pool) and phase
//       2. Unchanged it is adopted and its bytes wait in pending. With its PoW
//       missing its target, a target above MAX_TARGET, or a target easier than
//       its own max_bits (share_check.hpp share_init_verify), it gets no
//       pending entry, no cache entry and no chain entry; share_init_verify
//       on the same variant names that check as the reason
//   [10] contents end where the share ends: the real shares and sharereply
//       handlers (Legacy and Actual) refuse the fixture share with one byte
//       after its end (p2pool util/pack.py LateEnd), so it gets no entry and
//       is never handed on; the exact bytes load. Actual keeps exactly those
//       bytes as the raw copy; Legacy keeps no raw copy
//   [11] the size backstop (clean_tracker step 5b, cap_raw_share_maps): each
//       map over the cap is cleared on its own, a map at the cap is left
//       alone, and without the pass a map grows past the cap (the control).
//       clean_tracker calls the pass under its exclusive tracker lock (a
//       check over node.cpp's code lines, comments stripped)

#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>
#include <impl/bch/messages.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/asio/io_context.hpp>

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <source_location>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

#ifndef BCH_NODE_SRC
#error "BCH_NODE_SRC must be defined (path of impl/bch/node.cpp)"
#endif
#ifndef BCH_NODE_HPP_SRC
#error "BCH_NODE_HPP_SRC must be defined (path of impl/bch/node.hpp)"
#endif
#ifndef BCH_SHARE_TRACKER_SRC
#error "BCH_SHARE_TRACKER_SRC must be defined (path of impl/bch/share_tracker.hpp)"
#endif
#ifndef BCH_V35_KAT_DIR
#error "BCH_V35_KAT_DIR must point at src/impl/bch/test/fixtures/v35_real_share"
#endif

namespace {

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

uint256 H(uint64_t n) { return uint256(0x500000 + n); }

class RawNode : public bch::Legacy
{
public:
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    RawNode()
    {
        this->m_chain = &this->m_tracker.chain;
        // processing_shares_phase2 ends with run_think() when it admitted new
        // shares; with the slot held it returns at once (no io_context here).
        this->m_think_running.store(true);
    }

    void ingest(bch::HandleSharesData& d) { this->processing_shares_phase2(d, NetService{}); }

    /// The full inbound path: phase 1 on the verify pool, then phase 2 posted
    /// to `ioc`, run here until it has run.
    bool ingest_verified(bch::HandleSharesData& d, boost::asio::io_context& ioc)
    {
        this->m_context = &ioc;
        this->processing_shares(d, NetService{});
        std::size_t ran = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (ran == 0 && std::chrono::steady_clock::now() < deadline)
        {
            ran += ioc.run_for(std::chrono::milliseconds(10));
            ioc.restart();
        }
        this->m_context = nullptr;
        return ran > 0;
    }

    bool in_chain(const uint256& h) { return this->m_tracker.chain.contains(h); }
    bool pending(const uint256& h) const { return this->m_raw_share_pending.count(h) != 0; }
    bool cached(const uint256& h) const { return this->m_raw_share_cache.count(h) != 0; }
    std::size_t pending_size() const { return this->m_raw_share_pending.size(); }
    std::size_t cache_size() const { return this->m_raw_share_cache.size(); }
    std::vector<unsigned char> pending_bytes(const uint256& h) const
    {
        auto it = this->m_raw_share_pending.find(h);
        return it == this->m_raw_share_pending.end() ? std::vector<unsigned char>{}
                                                     : it->second.contents.m_data;
    }
    bool remove(const uint256& h) { return this->m_tracker.chain.remove(h); }
    bool attempt_verify(const uint256& h) { return this->m_tracker.attempt_verify(h); }
    /// What attempt_verify does after verify_share() returned.
    void verified(const uint256& h) { this->m_tracker.m_on_share_verified(h); }

    void set_raw_cap(std::size_t n) { this->m_max_raw_shares = n; }
    void put_pending(const uint256& h, const chain::RawShare& r) { this->m_raw_share_pending[h] = r; }
    void put_cached(const uint256& h, const chain::RawShare& r) { this->m_raw_share_cache[h] = r; }
    /// clean_tracker step 5b, under the lock clean_tracker holds.
    void cap_pass()
    {
        std::unique_lock lock(this->m_tracker_mutex);
        this->cap_raw_share_maps();
    }
};

bch::MergedMiningShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new bch::MergedMiningShare(hash, prev);
    s->m_desired_version = 36;
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

chain::RawShare raw_of(unsigned char tag)
{
    chain::RawShare r;
    r.type = 36;
    r.contents.m_data = {tag, 0x01, 0x02, 0x03};
    return r;
}

void add_to(bch::HandleSharesData& d, bch::MergedMiningShare* s, unsigned char tag)
{
    bch::ShareType v;
    v = s;
    d.add(v, {}, raw_of(tag));
}

// [1]
void AdoptedBytesWaitForVerification()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(1), H(0)), 0xa1);
        node.ingest(d);
    }
    REQUIRE(node.in_chain(H(1)), "phase 2 adopts a new share");
    CHECK(node.pending(H(1)), "an adopted share's bytes wait in the pending map");
    CHECK(!node.cached(H(1)), "the cache takes no bytes before verification");
    CHECK(node.cache_size() == 0, "the cache is empty");
}

// [2]
void ADuplicateChangesNeitherMap()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(2), H(0)), 0xa2);
        node.ingest(d);
    }
    REQUIRE(node.pending(H(2)), "the first copy is adopted");
    const auto first = node.pending_bytes(H(2));
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(2), H(0)), 0xb2);   // same hash, new allocation, other bytes
        node.ingest(d);
    }
    CHECK(node.pending_bytes(H(2)) == first, "a duplicate does not replace the adopted copy's bytes");
    CHECK(node.pending_size() == 1, "a duplicate adds no pending entry");
    CHECK(node.cache_size() == 0, "a duplicate adds no cache entry");
}

// [3]
void APhaseOneFailureLeavesNoEntry()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        auto* s = new bch::MergedMiningShare();   // null hash: phase 1 threw
        REQUIRE(s->m_hash.IsNull(), "a default share has a null hash");
        add_to(d, s, 0xa3);
        node.ingest(d);
    }
    CHECK(node.pending_size() == 0, "a share phase 2 skips leaves no pending entry");
    CHECK(node.cache_size() == 0, "a share phase 2 skips leaves no cache entry");
}

// [4]
void RemovedBeforeVerificationEmptiesPending()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(4), H(0)), 0xa4);
        node.ingest(d);
    }
    REQUIRE(node.pending(H(4)), "adopted, waiting for verification");
    REQUIRE(node.remove(H(4)), "the chain drops it (a prune, a stale head)");
    CHECK(!node.pending(H(4)), "the chain's removal erases the pending bytes");
    CHECK(node.pending_size() == 0 && node.cache_size() == 0, "both maps are empty");
}

// [5]
void RefusedByVerifyShareEmptiesPending()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        // No parent (null prev): attempt_verify reaches verify_share(), which
        // refuses this share (no coinbase, no gentx).
        add_to(d, mk(H(5), uint256()), 0xa5);
        node.ingest(d);
    }
    REQUIRE(node.pending(H(5)), "adopted, waiting for verification");
    CHECK(!node.attempt_verify(H(5)), "verify_share() refuses the share");
    CHECK(node.in_chain(H(5)), "the share is still in the chain (no removal yet)");
    CHECK(!node.pending(H(5)), "a refusal erases the pending bytes");
    CHECK(!node.cached(H(5)), "a refused share never enters the cache");
}

// [6]
void VerificationMovesTheBytesToTheCache()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(6), H(0)), 0xa6);
        node.ingest(d);
    }
    REQUIRE(node.pending(H(6)), "adopted, waiting for verification");
    node.verified(H(6));
    CHECK(node.cached(H(6)), "verification moves the bytes into the cache");
    CHECK(!node.pending(H(6)), "and out of the pending map");
}

// [7]
void APrunedShareIngestedAgainDoesNotGrowTheCache()
{
    RawNode node;
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(7), H(0)), 0xa7);
        node.ingest(d);
    }
    node.verified(H(7));
    REQUIRE(node.cached(H(7)) && node.cache_size() == 1, "verified and cached");
    REQUIRE(node.remove(H(7)), "pruned");
    CHECK(node.cache_size() == 0, "the prune erased the cache entry");
    {
        bch::HandleSharesData d;
        add_to(d, mk(H(7), H(0)), 0xa7);   // the same share, sent again
        node.ingest(d);
    }
    CHECK(node.in_chain(H(7)), "the chain takes it again");
    CHECK(node.cache_size() == 0, "the cache does not grow: an ingested share is not verified");
    CHECK(node.pending(H(7)), "its bytes wait in pending again");
}

std::vector<unsigned char> unhex(const std::string& s)
{
    std::vector<unsigned char> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

/// `src` with comments and the insides of string and char literals blanked
/// (newlines kept), so a search finds only code.
std::string code_only(const std::string& src)
{
    std::string out(src);
    enum { Code, Line, Block, Str, Chr } st = Code;
    for (std::size_t i = 0; i < out.size(); ++i)
    {
        const char c = src[i];
        const char n = i + 1 < src.size() ? src[i + 1] : '\0';
        switch (st)
        {
        case Code:
            if (c == '/' && n == '/') { st = Line; out[i] = ' '; }
            else if (c == '/' && n == '*') { st = Block; out[i] = ' '; }
            else if (c == '"') st = Str;
            else if (c == '\'') st = Chr;
            break;
        case Line:
            if (c == '\n') st = Code; else out[i] = ' ';
            break;
        case Block:
            if (c == '*' && n == '/') { out[i] = ' '; out[i + 1] = ' '; ++i; st = Code; }
            else if (c != '\n') out[i] = ' ';
            break;
        case Str:
        case Chr:
            if (c == '\\') { out[i] = ' '; if (i + 1 < out.size() && n != '\n') out[++i] = ' '; }
            else if ((st == Str && c == '"') || (st == Chr && c == '\'')) st = Code;
            else if (c != '\n') out[i] = ' ';
            break;
        }
    }
    return out;
}

std::size_t count_of(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (std::size_t pos = 0; (pos = hay.find(needle, pos)) != std::string::npos; pos += needle.size())
        ++n;
    return n;
}

// [8]
void TheCacheIsFilledOnlyAfterVerification()
{
    const auto cpp = read_file(BCH_NODE_SRC);
    const auto hpp = read_file(BCH_NODE_HPP_SRC);
    const auto trk = read_file(BCH_SHARE_TRACKER_SRC);
    REQUIRE(!cpp.empty() && !hpp.empty() && !trk.empty(), "sources found");

    CHECK(count_of(cpp, "m_raw_share_cache[") == 0, "node.cpp writes no cache entry");
    CHECK(count_of(hpp, "m_raw_share_cache[") == 1, "node.hpp writes the cache in one place");
    const auto hook = hpp.find("m_tracker.m_on_share_verified = [this]");
    const auto write = hpp.find("m_raw_share_cache[");
    const auto hook_end = hpp.find("};", hook);
    CHECK(hook != std::string::npos && hook < write && write < hook_end,
          "the one cache write is inside the verified hook");

    const auto av = trk.find("bool attempt_verify(const uint256& share_hash)");
    REQUIRE(av != std::string::npos, "attempt_verify found");
    const auto vs = trk.find("verify_share(*obj, *this)", av);
    const auto fail = trk.find("m_on_share_verify_failed(share_hash)", av);
    const auto ok = trk.find("m_on_share_verified(share_hash)", av);
    CHECK(vs != std::string::npos && fail != std::string::npos && ok != std::string::npos,
          "attempt_verify calls verify_share and both hooks");
    CHECK(vs < fail && fail < ok, "the refusal hook sits in the catch; the verified hook after it");

    // Phase 2 parks the bytes after the dup test and the add.
    const auto p2 = cpp.find("void NodeImpl::processing_shares_phase2(");
    REQUIRE(p2 != std::string::npos, "phase 2 found");
    const auto dup = cpp.find("++dup_count;", p2);
    const auto add = cpp.find("m_tracker.add(share);", p2);
    const auto park = cpp.find("m_raw_share_pending[share.hash()]", p2);
    CHECK(dup < add && add < park, "the pending write follows the dup test and the add");
}

const char* kTipHash = "00000000000000024caa7c331324405ca75f1bc4363bc84f62780505a7f7988b";

std::string fixture_hex()
{
    auto s = read_file((std::string(BCH_V35_KAT_DIR) + "/tip_share.hex").c_str());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
        s.pop_back();
    return s;
}

// The public share as a peer sends it: loaded from its wire bytes, hash not yet
// computed (phase 1 computes it), with the same bytes beside it.
void add_fixture(bch::HandleSharesData& d, const std::vector<unsigned char>& bytes,
                 void (*change)(bch::PaddingBugfixShare&))
{
    PackStream ps(bytes);
    auto share = bch::load_share(35, ps, NetService{"kat", 0});
    share.ACTION({
        if constexpr (std::is_same_v<share_t, bch::PaddingBugfixShare>)
            if (change) change(*obj);
    });
    d.add(share, {}, chain::RawShare(35, BaseScript(bytes)));
}

void through_both_phases(RawNode& node, const std::vector<unsigned char>& bytes,
                         void (*change)(bch::PaddingBugfixShare&), bool& ran)
{
    boost::asio::io_context ioc;
    bch::HandleSharesData d;
    add_fixture(d, bytes, change);
    ran = node.ingest_verified(d, ioc);
}

// [9]
void TheTargetChecksComeFirst()
{
    const auto hexs = fixture_hex();
    REQUIRE(!hexs.empty(), "fixture tip_share.hex found");
    const auto bytes = unhex(hexs);
    uint256 tip;
    tip.SetHex(kTipHash);

    {   // control: the share as published passes phase 1 and is adopted
        RawNode node;
        bool ran = false;
        through_both_phases(node, bytes, nullptr, ran);
        REQUIRE(ran, "phase 2 ran");
        CHECK(node.in_chain(tip), "the public share passes phase 1 and is adopted");
        CHECK(node.pending(tip), "its bytes wait in pending");
        CHECK(node.cache_size() == 0, "and not in the cache");
    }

    struct Variant
    {
        const char* name;
        void (*change)(bch::PaddingBugfixShare&);
        const char* reason;   // share_init_verify's refusal for this variant
    };
    const Variant variants[] = {
        {"PoW misses its target",
         [](bch::PaddingBugfixShare& s) { s.m_min_header.m_nonce += 1; },
         "share PoW hash does not meet target"},
        {"target above MAX_TARGET",
         [](bch::PaddingBugfixShare& s) { s.m_bits = 0x1e00ffff; s.m_max_bits = 0x1e00ffff; },
         "share target exceeds MAX_TARGET"},
        {"target easier than its own max_bits",
         [](bch::PaddingBugfixShare& s) { s.m_max_bits = s.m_bits - 0x01000000; },
         "share target exceeds max_target"},
    };
    for (const auto& v : variants)
    {
        {   // the reason: the check that refuses it in phase 1
            PackStream ps(bytes);
            auto share = bch::load_share(35, ps, NetService{"kat", 0});
            std::string why;
            share.ACTION({
                if constexpr (std::is_same_v<share_t, bch::PaddingBugfixShare>)
                {
                    v.change(*obj);
                    try { bch::share_init_verify(*obj, true); }
                    catch (const std::exception& e) { why = e.what(); }
                }
            });
            share.destroy();
            CHECK(why.find(v.reason) != std::string::npos,
                  v.name << ": refused by \"" << v.reason << "\", got \"" << why << "\"");
        }
        RawNode node;
        bool ran = false;
        through_both_phases(node, bytes, v.change, ran);
        REQUIRE(ran, "phase 2 ran (" << v.name << ")");
        CHECK(node.pending_size() == 0, v.name << ": no pending entry");
        CHECK(node.cache_size() == 0, v.name << ": no cache entry");
        CHECK(!node.in_chain(tip), v.name << ": not in the chain");
    }
}

using boost::asio::ip::tcp;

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

// A connected loopback peer, as the handlers see one.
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

// The real shares / sharereply handlers of `Proto`.
template <typename Proto>
class HandlerNode : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    HandlerNode()
    {
        this->m_chain = &this->m_tracker.chain;
        this->m_think_running.store(true);
    }

    // A shares message, through phase 1 and phase 2 when it handed anything on.
    void shares(const chain::RawShare& raw, bch::NodeImpl::peer_ptr peer)
    {
        boost::asio::io_context ioc;
        this->m_context = &ioc;
        auto m = std::make_unique<bch::message_shares>();
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
        std::size_t ran = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (ran == 0 && std::chrono::steady_clock::now() < deadline)
        {
            ran += ioc.run_for(std::chrono::milliseconds(10));
            ioc.restart();
        }
        this->m_context = nullptr;
    }

    // A good sharereply for a request this node never made.
    void sharereply(const chain::RawShare& raw, bch::NodeImpl::peer_ptr peer)
    {
        auto m = std::make_unique<bch::message_sharereply>();
        m->m_id = uint256(0x7e57);
        m->m_result = bch::ShareReplyResult::good;
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
    }

    bool in_chain(const uint256& h) { return this->m_tracker.chain.contains(h); }
    std::size_t chain_size() { return this->m_tracker.chain.size(); }
    std::size_t pending_size() const { return this->m_raw_share_pending.size(); }
    std::vector<unsigned char> pending_bytes(const uint256& h) const
    {
        auto it = this->m_raw_share_pending.find(h);
        return it == this->m_raw_share_pending.end() ? std::vector<unsigned char>{}
                                                     : it->second.contents.m_data;
    }
};

template <typename Proto>
void ContentsEndWhereTheShareEnds()
{
    const auto hexs = fixture_hex();
    REQUIRE(!hexs.empty(), "fixture tip_share.hex found");
    const auto exact = unhex(hexs);
    auto longer = exact;
    longer.push_back(0x00);
    uint256 tip;
    tip.SetHex(kTipHash);

    {   // the direct load
        chain::RawShare raw(35, BaseScript(longer));
        bool refused = false;
        try { auto s = bch::load_share(raw, NetService{"kat", 0}); s.destroy(); }
        catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused, "load_share refuses contents with a byte after the share");
        chain::RawShare ok(35, BaseScript(exact));
        auto s = bch::load_share(ok, NetService{"kat", 0});
        CHECK(bch::share_ptr_id(s) != nullptr, "the exact contents load");
        s.destroy();
    }

    SocketPeer p;
    {   // shares: one byte over -> refused at load, nothing handed on
        HandlerNode<Proto> node;
        node.shares(chain::RawShare(35, BaseScript(longer)), p.peer);
        CHECK(node.chain_size() == 0, "shares: the longer contents are not adopted");
        CHECK(node.pending_size() == 0, "shares: no pending entry");
    }
    {   // shares: the exact bytes -> adopted. Actual keeps the received bytes,
        // and the kept copy is exactly them; Legacy keeps no raw copy (its
        // handler adds the share alone, and the store packs it).
        HandlerNode<Proto> node;
        node.shares(chain::RawShare(35, BaseScript(exact)), p.peer);
        CHECK(node.in_chain(tip), "shares: the exact contents are adopted");
        if constexpr (std::is_same_v<Proto, bch::Actual>)
            CHECK(node.pending_bytes(tip) == exact, "shares: the kept raw copy is the share's bytes");
        else
            CHECK(node.pending_size() == 0, "shares (Legacy): no raw copy is kept");
    }
    {   // sharereply: one byte over -> refused at load, never in the reply
        HandlerNode<Proto> node;
        const auto before = bch::orphan_share_destroy_counter().load();
        node.sharereply(chain::RawShare(35, BaseScript(longer)), p.peer);
        CHECK(bch::orphan_share_destroy_counter().load() == before,
              "sharereply: the longer contents never reach the reply");
    }
    {   // sharereply: the exact bytes load and are freed with the unclaimed reply
        HandlerNode<Proto> node;
        const auto before = bch::orphan_share_destroy_counter().load();
        node.sharereply(chain::RawShare(35, BaseScript(exact)), p.peer);
        CHECK(bch::orphan_share_destroy_counter().load() == before + 1,
              "sharereply: the exact contents load (and the unclaimed reply frees them)");
    }
}

// [11]
void EachRawMapIsCappedOnItsOwn()
{
    {
        RawNode node;
        node.set_raw_cap(3);
        for (unsigned char i = 1; i <= 5; ++i) node.put_pending(H(1100 + i), raw_of(i));
        for (unsigned char i = 1; i <= 3; ++i) node.put_cached(H(1200 + i), raw_of(i));
        CHECK(node.pending_size() == 5, "control: without the pass, pending grows past the cap");
        node.cap_pass();
        CHECK(node.pending_size() <= 3, "after the pass, pending is within the cap");
        CHECK(node.cache_size() == 3, "the cache, at the cap, is left alone");

        node.put_cached(H(1204), raw_of(4));
        node.put_pending(H(1106), raw_of(6));
        CHECK(node.cache_size() == 4, "control: without the pass, the cache grows past the cap");
        node.cap_pass();
        CHECK(node.cache_size() <= 3, "after the pass, the cache is within the cap");
        CHECK(node.pending_size() == 1, "pending, under the cap, is left alone");
    }

    // The live path: clean_tracker calls the pass, inside the scope of its
    // exclusive tracker lock. Searched over code only (comments stripped).
    const auto code = code_only(read_file(BCH_NODE_SRC));
    const auto npos = std::string::npos;
    const auto fn = code.find("void NodeImpl::clean_tracker()");
    REQUIRE(fn != npos, "clean_tracker found");
    const auto fn_end = code.find("\nvoid NodeImpl::", fn + 1);
    const auto lock = code.find("std::unique_lock lock(m_tracker_mutex);", fn);
    const auto call = code.find("cap_raw_share_maps();", fn);
    REQUIRE(call != npos && call < fn_end, "clean_tracker calls cap_raw_share_maps()");
    CHECK(count_of(code.substr(fn, fn_end - fn), "cap_raw_share_maps();") == 1, "exactly once");
    REQUIRE(lock != npos && lock < call, "after it takes the exclusive tracker lock");
    int depth = 0;
    bool closed = false;
    for (auto i = lock; i < call; ++i)
    {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth < 0) closed = true;
    }
    CHECK(!closed, "and before that lock's scope ends");
}

int run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    fn();
    std::cout << "  " << (g_case_failures == 0 ? "PASS" : "FAIL") << "  " << name << "\n";
    g_failures += g_case_failures;
    return g_case_failures;
}

} // namespace

int run_raw_share_bytes_checks()
{
    g_failures = 0;
    run_case("[1] adopted bytes wait for verification", AdoptedBytesWaitForVerification);
    run_case("[2] a duplicate changes neither map", ADuplicateChangesNeitherMap);
    run_case("[3] a phase-1 failure leaves no entry", APhaseOneFailureLeavesNoEntry);
    run_case("[4] removed before verification: pending empty", RemovedBeforeVerificationEmptiesPending);
    run_case("[5] refused by verify_share: pending empty, never cached", RefusedByVerifyShareEmptiesPending);
    run_case("[6] verification moves the bytes to the cache", VerificationMovesTheBytesToTheCache);
    run_case("[7] a pruned share ingested again: the cache does not grow",
             APrunedShareIngestedAgainDoesNotGrowTheCache);
    run_case("[8] the cache is filled only after verification", TheCacheIsFilledOnlyAfterVerification);
    run_case("[9] the target checks come before any entry", TheTargetChecksComeFirst);
    run_case("[10] contents end where the share ends (Legacy)", ContentsEndWhereTheShareEnds<bch::Legacy>);
    run_case("[10] contents end where the share ends (Actual)", ContentsEndWhereTheShareEnds<bch::Actual>);
    run_case("[11] each raw-share map is capped on its own", EachRawMapIsCappedOnItsOwn);
    std::cout << "raw_share_bytes: " << (g_failures == 0 ? "ALL PASS" : "FAILURES") << "\n";
    return g_failures;
}
