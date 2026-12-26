// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A pool block found by ANY node gets its /recent_blocks row on this node
// (bch/dashboard_found_block.hpp, NodeImpl::record_found_block_row and the
// recorder pool_entrypoint.hpp wires).
//
//   [1] row_from_share: the row's facts come from the share alone -- the hash
//       is the share hash, the height the coinbase's BIP34 push, the time the
//       header's, the miner the share's payout address in the dashboard's
//       form, the network difficulty the header's bits; for a v33 share
//       (pubkey hash), a v34 share (address string) and a v36 share (typed
//       pubkey hash). An address the v35 rule refuses gives no miner and no
//       throw.
//   [2] the real NodeImpl: the tracker's block-found hook records the row even
//       with no won-block sink wired, after the relay step, and also when
//       the relay throws (the throw then leaves the hook as before); a hash
//       the chain does not hold and a node with no recorder record nothing;
//       teardown drops the recorder.
//   [3] source pins: the hook relays first and records after it; the
//       entrypoint posts the row to the io_context and records it as a
//       sharechain peer's block under the BCH label with the block's own
//       height, then schedules its verification; the stratum arm records
//       this node's own blocks as this node's.
//
// HARNESS: plain main()/CHECK; run_peer_found_block_checks() rides the
// allowlisted bch_embedded_block_broadcast_test executable.
// ---------------------------------------------------------------------------
#include <impl/bch/node.hpp>
#include <impl/bch/dashboard_found_block.hpp>
#include <impl/bch/share.hpp>
#include <impl/bch/share_check.hpp>
#include <core/address_utils.hpp>
#include <core/filesystem.hpp>
#include <core/sharechain_dashboard_views.hpp>
#include <core/test/log_record_capture.hpp>

#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

#ifndef BCH_NODE_HPP_SRC
#error "BCH_NODE_HPP_SRC must be defined (path of impl/bch/node.hpp)"
#endif
#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must be defined (path of impl/bch/pool_entrypoint.hpp)"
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

// Block 982295 (2026-12-18): found through another node of the pool.
constexpr uint32_t    kHeight    = 982295;
constexpr uint32_t    kTime      = 1797616573;
constexpr uint32_t    kBlockBits = 0x1801f7a8;
constexpr uint32_t    kShareBits = 0x1a0ffff0;
constexpr uint64_t    kSubsidy   = 312698505;
const char* const     kHash      = "0000000000000000011dbd4550238ea9ba22c4038c498d7112e67f6f0645c8cd";
const char* const     kPrev      = "00000000000000000014ffc2e5c4a1e0b7c3d2f1a0b9c8d7e6f5a4b3c2d1e0f9";
// Its miner: one script, three strings (v35 address KAT vector).
const char* const     kMinerCash = "bitcoincash:qpwehj6evdqlsujt45jzdzqmw2y8ahylugpxvfjkfr";
const char* const     kMinerBare = "qpwehj6evdqlsujt45jzdzqmw2y8ahylugpxvfjkfr";
const char* const     kMinerLeg  = "19XxUcyUVqh1HnDHZFJxS6BN66iLBv12Bj";
const unsigned char   kMinerHash[20] = {
    0x5d, 0x9b, 0xcb, 0x59, 0x63, 0x41, 0xf8, 0x72, 0x4b, 0xad,
    0x24, 0x26, 0x88, 0x1b, 0x72, 0x88, 0x7e, 0xdc, 0x9f, 0xe2};

uint160 miner_hash()
{
    uint160 h;
    std::memcpy(h.data(), kMinerHash, sizeof(kMinerHash));
    return h;
}

// A coinbase scriptSig: the BIP34 push of `height` (none for 0), then a tag.
std::vector<unsigned char> script_sig(uint32_t height)
{
    std::vector<unsigned char> s;
    if (height >= 1 && height <= 16) {
        s.push_back(static_cast<unsigned char>(0x50 + height));
    } else if (height > 16) {
        std::vector<unsigned char> n;
        for (uint32_t v = height; v; v >>= 8)
            n.push_back(static_cast<unsigned char>(v & 0xff));
        if (n.back() & 0x80)
            n.push_back(0);
        s.push_back(static_cast<unsigned char>(n.size()));
        s.insert(s.end(), n.begin(), n.end());
    }
    const std::string tag = "/c2pool-bch/";
    s.insert(s.end(), tag.begin(), tag.end());
    return s;
}

template <class ShareT>
void fill(ShareT& s, uint32_t height)
{
    s.m_hash = uint256S(kHash);
    s.m_prev_hash = uint256S(kPrev);
    s.m_min_header.m_version = 0x20000000;
    s.m_min_header.m_previous_block = uint256S(kPrev);
    s.m_min_header.m_timestamp = kTime;
    s.m_min_header.m_bits = kBlockBits;
    s.m_min_header.m_nonce = 7;
    s.m_coinbase.m_data = script_sig(height);
    s.m_subsidy = kSubsidy;
    s.m_bits = kShareBits;
    s.m_max_bits = kShareBits;
    s.m_absheight = 8766;
}

// The address the dashboard's window shows for the 982295 miner's script.
bool is_miner_address(const std::string& a)
{
    return a == kMinerBare || a == kMinerLeg;
}

// ---- [1] row_from_share ---------------------------------------------------

void RowFromV33Share()
{
    bch::NewShare s;
    fill(s, kHeight);
    s.m_pubkey_hash = miner_hash();
    const auto row = bch::dashboard::row_from_share(uint256S(kHash), s, /*testnet=*/false);
    CHECK(row.block_hash == uint256S(kHash), "the block hash is the share hash");
    CHECK(row.share_hash == std::string(kHash), "share " << row.share_hash);
    CHECK(row.height == kHeight, "height from the coinbase push, got " << row.height);
    CHECK(row.timestamp == kTime, "time from the header, got " << row.timestamp);
    CHECK(row.subsidy == kSubsidy, "subsidy " << row.subsidy);
    CHECK(is_miner_address(row.miner), "miner " << row.miner);
    CHECK(row.miner == core::sharechain_views::script_address(bch::get_share_script(&s), false),
          "the miner is written as the sharechain window writes it");
    const double net = chain::target_to_difficulty(chain::bits_to_target(kBlockBits));
    const double shr = chain::target_to_difficulty(chain::bits_to_target(kShareBits));
    CHECK(row.network_difficulty == net, "network difficulty from the header bits " << row.network_difficulty);
    CHECK(row.share_difficulty == shr, "share difficulty from the share bits " << row.share_difficulty);
    CHECK(row.network_difficulty > row.share_difficulty * 1000.0, "the two difficulties are not swapped");
}

void RowFromV34AddressShare()
{
    bch::SegwitMiningShare s;
    fill(s, kHeight);
    const std::string a = kMinerCash;
    s.m_address.m_data.assign(a.begin(), a.end());
    const auto row = bch::dashboard::row_from_share(uint256S(kHash), s, false);
    CHECK(is_miner_address(row.miner), "a v34 share's address string, as the window writes it: " << row.miner);
    CHECK(row.height == kHeight, "height " << row.height);
}

void RowFromV36TypedShare()
{
    bch::MergedMiningShare s;
    fill(s, kHeight);
    s.m_pubkey_hash = miner_hash();
    s.m_pubkey_type = 0;
    const auto row = bch::dashboard::row_from_share(uint256S(kHash), s, false);
    CHECK(is_miner_address(row.miner), "v36 P2PKH miner " << row.miner);
    s.m_pubkey_type = 2;   // P2SH over the same hash: another address
    const auto p2sh = bch::dashboard::row_from_share(uint256S(kHash), s, false);
    CHECK(!p2sh.miner.empty() && p2sh.miner != row.miner, "the pubkey type selects the script: " << p2sh.miner);
}

void RowHeights()
{
    bch::NewShare s;
    fill(s, 1);
    s.m_pubkey_hash = miner_hash();
    CHECK(bch::dashboard::row_from_share(uint256S(kHash), s, false).height == 1, "OP_1 is height 1");
    s.m_coinbase.m_data = script_sig(16);
    CHECK(bch::dashboard::row_from_share(uint256S(kHash), s, false).height == 16, "OP_16 is height 16");
    s.m_coinbase.m_data = script_sig(0);
    CHECK(bch::dashboard::row_from_share(uint256S(kHash), s, false).height == 0,
          "no push: height unknown (0), never the share chain's height");
    s.m_coinbase.m_data.clear();
    CHECK(bch::dashboard::row_from_share(uint256S(kHash), s, false).height == 0, "empty scriptSig: 0");
}

void RefusedAddressGivesNoMiner()
{
    bch::SegwitMiningShare s;
    fill(s, kHeight);
    const std::string a = "bitcoincash:";   // the v35 rule refuses it (ValueError)
    s.m_address.m_data.assign(a.begin(), a.end());
    std::optional<bch::dashboard::FoundBlockRow> row;
    try {
        row = bch::dashboard::row_from_share(uint256S(kHash), s, false);
    } catch (...) {
    }
    REQUIRE(row.has_value(), "a refused address never throws out of row_from_share");
    CHECK(row->miner.empty(), "no miner, got " << row->miner);
    CHECK(row->height == kHeight, "the other facts stay");
}

// ---- [2] the real NodeImpl ------------------------------------------------

class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-peerblock-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

class Probe : public bch::Legacy
{
public:
    static constexpr std::size_t held_cap = kHeldFoundBlockRows;   // protected in the node

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    void add_block_share()
    {
        auto* sh = new bch::NewShare();
        fill(*sh, kHeight);
        sh->m_prev_hash.SetNull();
        sh->m_desired_version = 33;
        sh->m_pubkey_hash = miner_hash();
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
    }
};

void HookRecordsWithoutASink()
{
    PrivateDataDir dir;
    Probe node;
    node.add_block_share();
    std::vector<bch::dashboard::FoundBlockRow> rows;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow& r) { rows.push_back(r); });
    REQUIRE(!node.has_block_broadcaster(), "harness: no won-block sink");
    REQUIRE(static_cast<bool>(node.tracker().m_on_block_found), "the node binds the tracker's hook");

    node.tracker().m_on_block_found(uint256S(kHash));
    REQUIRE(rows.size() == 1, "one row for one block share, got " << rows.size());
    CHECK(rows[0].block_hash == uint256S(kHash), "hash");
    CHECK(rows[0].height == kHeight, "height " << rows[0].height);
    CHECK(rows[0].timestamp == kTime, "time " << rows[0].timestamp);
    CHECK(is_miner_address(rows[0].miner), "miner " << rows[0].miner);
    CHECK(rows[0].subsidy == kSubsidy, "subsidy");

    node.tracker().m_on_block_found(uint256S("00000000000000000000000000000000000000000000000000000000000abcde"));
    CHECK(rows.size() == 1, "a hash the chain does not hold records nothing");

    node.set_found_block_recorder({});
    node.tracker().m_on_block_found(uint256S(kHash));
    CHECK(rows.size() == 1, "no recorder: the row is held, not lost");
    CHECK(node.held_found_block_rows() == 1, "held " << node.held_found_block_rows());
}

// A block share verified before the entrypoint sets the recorder keeps its
// row: the node holds it and hands it over when the recorder is set.
void RowsBeforeTheRecorderAreHandedOver()
{
    PrivateDataDir dir;
    Probe node;
    node.add_block_share();
    REQUIRE(!node.has_found_block_recorder(), "harness: no recorder yet");
    node.tracker().m_on_block_found(uint256S(kHash));
    CHECK(node.held_found_block_rows() == 1, "one row held, got " << node.held_found_block_rows());

    std::vector<bch::dashboard::FoundBlockRow> rows;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow& r) { rows.push_back(r); });
    REQUIRE(rows.size() == 1, "the held row is handed over, got " << rows.size());
    CHECK(rows[0].block_hash == uint256S(kHash), "the held row is the block's");
    CHECK(rows[0].height == kHeight, "height " << rows[0].height);
    CHECK(node.held_found_block_rows() == 0, "nothing stays held");
    node.tracker().m_on_block_found(uint256S(kHash));
    CHECK(rows.size() == 2, "with a recorder the row goes straight to it");
    CHECK(node.held_found_block_rows() == 0, "and is not held");
}

// The held rows are bounded, and teardown drops them.
void HeldRowsAreBoundedAndDroppedAtTeardown()
{
    PrivateDataDir dir;
    Probe node;
    node.add_block_share();
    const std::size_t cap = Probe::held_cap;
    for (std::size_t i = 0; i < cap + 6; ++i)
        node.tracker().m_on_block_found(uint256S(kHash));
    CHECK(node.held_found_block_rows() == cap, "held " << node.held_found_block_rows() << " of " << cap);
    node.stop_for_teardown();
    CHECK(node.held_found_block_rows() == 0, "teardown drops the held rows");
    int calls = 0;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) { ++calls; });
    CHECK(calls == 0, "nothing is handed over after teardown");
}

// The relay never depends on the row: a recorder that throws (a standard
// exception or anything else) throws nothing out of the hook, the relay step
// has run, and a throw while held rows are handed over stops none of the
// others.
void ARowThatThrowsNeverStopsTheRelay()
{
    PrivateDataDir dir;
    Probe node;
    node.add_block_share();
    REQUIRE(!node.has_block_broadcaster(), "harness: no won-block sink, so the relay step logs");
    const std::string relay_step = "NO broadcaster sink wired";
    auto relay_logged = [&](const core::test::LogRecordCapture& cap) {
        int n = 0;
        for (const auto& w : cap.warnings())
            if (w.find(relay_step) != std::string::npos) ++n;
        return n;
    };

    int calls = 0;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) {
        ++calls;
        throw std::runtime_error("ledger unavailable");
    });
    {
        core::test::LogRecordCapture cap;
        bool escaped = false;
        try { node.tracker().m_on_block_found(uint256S(kHash)); } catch (...) { escaped = true; }
        CHECK(!escaped, "a throwing recorder throws nothing out of the hook");
        CHECK(calls == 1, "the recorder ran");
        CHECK(relay_logged(cap) == 1, "the relay step ran");
    }

    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) { ++calls; throw 7; });
    {
        core::test::LogRecordCapture cap;
        bool escaped = false;
        try { node.tracker().m_on_block_found(uint256S(kHash)); } catch (...) { escaped = true; }
        CHECK(!escaped, "a non-standard throw leaves the hook neither");
        CHECK(calls == 2, "the recorder ran");
        CHECK(relay_logged(cap) == 1, "the relay step ran");
    }

    node.set_found_block_recorder({});
    node.tracker().m_on_block_found(uint256S(kHash));
    node.tracker().m_on_block_found(uint256S(kHash));
    REQUIRE(node.held_found_block_rows() == 2, "two rows held");
    int handed = 0;
    bool escaped = false;
    try {
        node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) {
            if (++handed == 1) throw std::runtime_error("first one");
        });
    } catch (...) { escaped = true; }
    CHECK(!escaped, "a throw while held rows are handed over stays inside");
    CHECK(handed == 2, "every held row is offered, got " << handed);
    CHECK(node.held_found_block_rows() == 0, "none stays held");
}

// With the real relay step (no sink: it logs a warning), the row comes after
// it: when the recorder runs, the relay step has already logged.
void TheRowFollowsTheRelay()
{
    PrivateDataDir dir;
    Probe node;
    node.add_block_share();
    REQUIRE(!node.has_block_broadcaster(), "harness: no won-block sink, so the relay step logs");
    core::test::LogRecordCapture cap;
    int rows = 0, relay_before = 0;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) {
        ++rows;
        for (const auto& w : cap.warnings())
            if (w.find("NO broadcaster sink wired") != std::string::npos) ++relay_before;
    });
    node.tracker().m_on_block_found(uint256S(kHash));
    CHECK(rows == 1, "one row, got " << rows);
    CHECK(relay_before == 1, "the relay step ran before the row");
}

// A node whose relay step returns or throws: the row follows in every case,
// and the throw leaves the hook as it does today.
class RelayProbe : public Probe
{
public:
    std::vector<std::string> calls;
    int mode = 0;   // 0 returns, 1 a standard throw, 2 any other throw

protected:
    void relay_won_block(const uint256&) override
    {
        calls.push_back("relay");
        if (mode == 1)
            throw std::runtime_error("link closed");
        if (mode == 2)
            throw 7;
    }
};

void ARelayThatThrowsStillGetsItsRow()
{
    PrivateDataDir dir;
    RelayProbe node;
    node.add_block_share();
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) { node.calls.push_back("row"); });
    node.tracker().m_on_block_found(uint256S(kHash));
    CHECK((node.calls == std::vector<std::string>{"relay", "row"}), "relay, then row");

    node.calls.clear();
    node.mode = 1;
    std::string what;
    try { node.tracker().m_on_block_found(uint256S(kHash)); }
    catch (const std::runtime_error& e) { what = e.what(); }
    catch (...) { what = "?"; }
    CHECK(what == "link closed", "the relay's throw leaves the hook as before, got '" << what << "'");
    CHECK((node.calls == std::vector<std::string>{"relay", "row"}), "a relay that throws still gets its row");

    node.calls.clear();
    node.mode = 2;
    bool other = false;
    try { node.tracker().m_on_block_found(uint256S(kHash)); } catch (int) { other = true; } catch (...) {}
    CHECK(other, "a non-standard throw leaves the hook as before");
    CHECK((node.calls == std::vector<std::string>{"relay", "row"}), "and the row follows it too");
}

void TeardownDropsTheRecorder()
{
    PrivateDataDir dir;
    Probe node;
    int calls = 0;
    node.set_found_block_recorder([&](const bch::dashboard::FoundBlockRow&) { ++calls; });
    CHECK(node.has_found_block_recorder(), "wired");
    node.stop_for_teardown();
    CHECK(!node.has_found_block_recorder(), "the recorder is cleared with the other callbacks");
    CHECK(calls == 0, "nothing recorded");
}

// ---- [3] source pins ------------------------------------------------------

std::string read_file(const char* path)
{
    std::ifstream in(path);
    CHECK(in.good(), "open " << path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// The text from `head` to the bracket that closes the first '(' or '{' after it.
std::string call_from(const std::string& src, const std::string& head)
{
    const auto at = src.find(head);
    if (at == std::string::npos)
        return {};
    const auto open = src.find_first_of("({", at + head.size() - 1);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '(' || src[i] == '{')
            ++depth;
        else if (src[i] == ')' || src[i] == '}')
            if (--depth == 0)
                return src.substr(at, i + 1 - at);
    }
    return {};
}

// The code of `src` with // comments removed.
std::string code_of(const std::string& src)
{
    std::string out;
    std::istringstream in(src);
    std::string line;
    while (std::getline(in, line)) {
        const auto c = line.find("//");
        out += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return out;
}

// The won block goes out first; its row follows, also when the relay throws,
// and the throw then leaves the hook as before.
void HookRecordsAfterItsRelay()
{
    const auto node = code_of(read_file(BCH_NODE_HPP_SRC));
    const auto hook = call_from(node, "m_tracker.m_on_block_found = [this](const uint256& share_hash) {");
    REQUIRE(!hook.empty(), "the hook is bound in node.hpp");
    const std::string rec_call = "record_found_block_row(share_hash);";
    const auto relay = hook.find("relay_won_block(share_hash);");
    const auto rec = hook.find(rec_call);
    REQUIRE(relay != std::string::npos && rec != std::string::npos, "the hook relays and records");
    CHECK(relay < rec, "the relay comes before the row");
    std::size_t recs = 0;
    for (auto p = hook.find(rec_call); p != std::string::npos; p = hook.find(rec_call, p + 1)) ++recs;
    CHECK(recs == 2, "a row after the relay and one when it throws, got " << recs);
    const auto rethrow = hook.find("throw;");
    CHECK(rethrow != std::string::npos && rec < rethrow, "the relay's throw goes on after its row");
    CHECK(hook.find("m_block_broadcaster") == std::string::npos, "the sink is the relay's, not the hook's");
}

void EntrypointPostsAPeerRow()
{
    const auto ep = code_of(read_file(BCH_POOL_ENTRYPOINT_SRC));
    const auto wire = call_from(ep, "node.set_found_block_recorder(");
    REQUIRE(!wire.empty(), "the entrypoint wires the recorder");
    const auto post = wire.find("boost::asio::post(ioc,");
    const auto rec = wire.find("mi->record_found_block(");
    REQUIRE(post != std::string::npos, "the row is posted to the io_context");
    CHECK(rec != std::string::npos && rec > post, "record_found_block runs in the posted handler");
    const auto call = call_from(wire, "mi->record_found_block(");
    CHECK(call.find("bch::found_block_ledger::kChainLabel") != std::string::npos, "the BCH label");
    CHECK(call.find("BlockAuthorship::sharechain_peer") != std::string::npos, "a sharechain peer's block");
    CHECK(call.find("row.height != 0") != std::string::npos, "the height is the block's own");
    CHECK(call.find("row.block_hash") != std::string::npos && call.find("row.timestamp") != std::string::npos,
          "hash and time from the row");
    CHECK(wire.find("mi->schedule_block_verification(row.share_hash);") != std::string::npos,
          "its verification is scheduled");
}

// The stratum arm records this node's own blocks as this node's: the hook
// above records every block share as a sharechain peer's, and the authorship
// only climbs, so without it an own block would show as another node's.
void StratumArmRecordsThisNode()
{
    const auto ep = code_of(read_file(BCH_POOL_ENTRYPOINT_SRC));
    const auto arm = call_from(ep, "work_source->set_on_found_block_fn(");
    REQUIRE(!arm.empty(), "the entrypoint wires the stratum arm");
    const auto call = call_from(arm, "mi->record_found_block(");
    REQUIRE(!call.empty(), "the stratum arm records the block");
    CHECK(call.find("BlockAuthorship::this_node") != std::string::npos, "as this node's block");
    CHECK(call.find("sharechain_peer") == std::string::npos, "never as a peer's");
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

int run_peer_found_block_checks()
{
    g_failures = 0;
    run_case("PeerFoundBlock.RowFromV33Share", RowFromV33Share);
    run_case("PeerFoundBlock.RowFromV34AddressShare", RowFromV34AddressShare);
    run_case("PeerFoundBlock.RowFromV36TypedShare", RowFromV36TypedShare);
    run_case("PeerFoundBlock.RowHeights", RowHeights);
    run_case("PeerFoundBlock.RefusedAddressGivesNoMiner", RefusedAddressGivesNoMiner);
    run_case("PeerFoundBlock.HookRecordsWithoutASink", HookRecordsWithoutASink);
    run_case("PeerFoundBlock.RowsBeforeTheRecorderAreHandedOver", RowsBeforeTheRecorderAreHandedOver);
    run_case("PeerFoundBlock.HeldRowsAreBoundedAndDroppedAtTeardown", HeldRowsAreBoundedAndDroppedAtTeardown);
    run_case("PeerFoundBlock.ARowThatThrowsNeverStopsTheRelay", ARowThatThrowsNeverStopsTheRelay);
    run_case("PeerFoundBlock.TheRowFollowsTheRelay", TheRowFollowsTheRelay);
    run_case("PeerFoundBlock.ARelayThatThrowsStillGetsItsRow", ARelayThatThrowsStillGetsItsRow);
    run_case("PeerFoundBlock.TeardownDropsTheRecorder", TeardownDropsTheRecorder);
    run_case("PeerFoundBlock.HookRecordsAfterItsRelay", HookRecordsAfterItsRelay);
    run_case("PeerFoundBlock.EntrypointPostsAPeerRow", EntrypointPostsAPeerRow);
    run_case("PeerFoundBlock.StratumArmRecordsThisNode", StratumArmRecordsThisNode);
    if (g_failures == 0)
        std::cout << "peer_found_block: ALL PASS\n";
    else
        std::cerr << "peer_found_block: " << g_failures << " FAILURE(S)\n";
    return g_failures;
}
