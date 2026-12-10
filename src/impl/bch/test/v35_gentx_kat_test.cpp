// SPDX-License-Identifier: AGPL-3.0-or-later
//
// v35 gentx KATs on the REAL bch::ShareTracker / generate_share_transaction /
// verify_share / create_local_share_v35 code paths.
//
//   RealShareGentxMatchesPublicNode   public share 00000000000000024caa7c33...
//       (absheight 4666976) with its full 4,319-share PPLNS window. The rebuilt
//       gentx is txid 15ef67f0... and byte-identical to the public node's
//       /web/share gentx.raw, and verify_share() accepts the share. Negative
//       witness: the deployed build's rule (registry without a CashAddr decoder,
//       raw-bytes fallback) gives 70ea74de..., the txid it logged as expected.
//                                                   FAILS before the fix
//   TwoAddressesOneScriptStaySeparate one script under three strings (q...,
//       bitcoincash:q..., 1...), an amount tie whose string order is not its
//       script order, and a miner using python's donation_address. Python pays
//       the three strings as three outputs and sorts the tie by string; expected
//       bytes from the python rule (tools/verify_gentx.py PY mode).
//                                                   FAILS before the fix
//   LocalShareIsVerifiable  our own v35 share (create_local_share_v35) carries
//       the python address form for its script and passes verify_share(); a
//       script with no v35 address form is refused.  FAILS before the fix
//   LocalShareCommitsItsStaleInfo  (#2250) a share minted with 253 or 254
//       passes verify_share(); with another byte it does not.
//   JobStaleInfoReachesTheMintedShare  (#2250) a real BCHWorkSource job that
//       announces orphan (253) gives a minted share that carries 253, commits
//       to the job's ref_hash and passes verify_share(). A solve on a job
//       built before a peer share became best is dead on arrival, and the
//       next job announces it as doa (254), not orphan (253); a solve after
//       the BCH block changed is dead on arrival too. See the case.
//
// HARNESS: plain int main()/CHECK. Runs from the already-allowlisted
// bch_embedded_block_broadcast_test executable (run_v35_gentx_kat_checks()).
// Fixture: test/fixtures/v35_real_share (raw share contents as in the store,
// the window as "bits donation address-index" rows, the public gentx.raw).

#include <impl/bch/share.hpp>
#include <impl/bch/share_tracker.hpp>
#include <impl/bch/stale_report.hpp>

#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../stratum/work_source.hpp"
#include "synthetic_chain.hpp"

#include <core/address_utils.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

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

std::string hex(const std::vector<unsigned char>& v)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    for (unsigned char b : v) { s += H[b >> 4]; s += H[b & 15]; }
    return s;
}

std::vector<unsigned char> unhex(const std::string& s)
{
    std::vector<unsigned char> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

std::string read_file(const std::string& name)
{
    std::ifstream f(std::string(BCH_V35_KAT_DIR) + "/" + name);
    std::stringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
        s.pop_back();
    return s;
}

uint256 u256(const std::string& display_hex)
{
    uint256 v;
    v.SetHex(display_hex);
    return v;
}

// A synthetic, unique share hash for window row i.
uint256 row_hash(uint32_t i)
{
    // uint256::begin() yields the eight 32-bit limbs (little-endian), not
    // bytes: limb 0 carries i, the top limb carries the 0x5a35 tag.
    uint256 h;
    h.SetNull();
    h.begin()[0] = i;
    h.begin()[7] = 0x5a350000u;
    return h;
}

struct Row { uint32_t bits; uint16_t donation; std::string address; };

// The public share and its parent, restored as node.cpp loads the store:
// load_share(35, contents), then m_hash from the store key.
const char* kTipHash    = "00000000000000024caa7c331324405ca75f1bc4363bc84f62780505a7f7988b";
const char* kParentHash = "00000000000000258a55e7f8d1962cba7117091a90fc0b562166392e85a9fe4a";
constexpr uint64_t kSubsidy   = 312633082;
constexpr uint32_t kBlockBits = 0x18023173;

bch::ShareType load_fixture_share(const std::string& file, const char* hash)
{
    auto bytes = unhex(read_file(file));
    PackStream ps(bytes);
    auto share = bch::load_share(35, ps, NetService{"kat", 0});
    const uint256 h = u256(hash);
    share.ACTION({ obj->m_hash = h; });
    return share;
}

// tracker := rows (deepest first, row 0 is the parent's parent and gets the
// real hash parent.m_prev_hash), then the parent, then the tip.
void build(bch::ShareTracker& tracker, const std::vector<Row>& rows, bool with_tip = true)
{
    auto parent = load_fixture_share("parent_share.hex", kParentHash);
    uint256 grandparent;
    parent.ACTION({ grandparent = obj->m_prev_hash; });
    for (size_t k = rows.size(); k-- > 0;)
    {
        const uint256 h = (k == 0) ? grandparent : row_hash(static_cast<uint32_t>(k));
        const uint256 prev = (k + 1 < rows.size()) ? row_hash(static_cast<uint32_t>(k + 1)) : uint256();
        auto* s = new bch::PaddingBugfixShare(h, prev);
        s->m_bits = rows[k].bits;
        s->m_max_bits = rows[k].bits;
        s->m_donation = rows[k].donation;
        s->m_desired_version = 35;
        s->m_address.m_data.assign(rows[k].address.begin(), rows[k].address.end());
        s->m_min_header.m_bits = kBlockBits;
        tracker.add(s);
    }
    tracker.add(parent);
    if (with_tip)
        tracker.add(load_fixture_share("tip_share.hex", kTipHash));
}

std::vector<Row> load_window()
{
    std::ifstream f(std::string(BCH_V35_KAT_DIR) + "/window_compact.txt");
    std::vector<std::string> table;
    std::vector<Row> rows;
    std::string line;
    while (std::getline(f, line))
    {
        if (line.empty() || line[0] == '#')
            continue;
        std::istringstream ls(line);
        if (line[0] == 'A')
        {
            std::string tag, addr;
            size_t idx = 0;
            ls >> tag >> idx >> addr;
            if (table.size() <= idx) table.resize(idx + 1);
            table[idx] = addr;
            continue;
        }
        std::string bits_hex;
        unsigned don = 0;
        size_t idx = 0;
        ls >> bits_hex >> don >> idx;
        rows.push_back({static_cast<uint32_t>(std::stoul(bits_hex, nullptr, 16)),
                        static_cast<uint16_t>(don), table.at(idx)});
    }
    return rows;
}

template <typename Fn>
void with_tip(bch::ShareTracker& tracker, Fn&& fn)
{
    tracker.chain.get_share(u256(kTipHash)).invoke([&](auto* obj) {
        using ST = std::remove_pointer_t<decltype(obj)>;
        if constexpr (std::is_same_v<ST, bch::PaddingBugfixShare>)
            fn(*obj);
    });
}

void RealShareGentxMatchesPublicNode()
{
    const auto rows = load_window();
    REQUIRE(rows.size() == 4319, "window rows: " << rows.size());
    bch::ShareTracker tracker;
    build(tracker, rows);

    const std::string expected_raw = read_file("expected_gentx.hex");
    bool ran = false;
    with_tip(tracker, [&](const bch::PaddingBugfixShare& tip) {
        ran = true;
        std::vector<unsigned char> bytes;
        const uint256 txid = bch::generate_share_transaction(tip, tracker, false, false, &bytes);
        CHECK(txid.GetHex() == "15ef67f0eb32e97e7d99f7035cfbf68f4592c3c7fe61baffd24a28d745d66d0b",
              "committed gentx txid, got " << txid.GetHex());
        CHECK(hex(bytes) == expected_raw, "gentx bytes differ from the public /web/share gentx.raw");

        // The whole check: init (ref_hash, hash_link, merkle, header) + the
        // gentx rebuild against the hash the share commits to.
        uint256 verified;
        try {
            verified = bch::verify_share(tip, tracker);
        } catch (const std::exception& e) {
            CHECK(false, "verify_share threw: " << e.what());
        }
        CHECK(verified.GetHex() == kTipHash, "verify_share hash " << verified.GetHex());

        // Negative witness: the deployed build's rule. core::address_to_script
        // with no CashAddr decoder registered (as in this executable), else the
        // raw address bytes; sorted by (amount, script).
        auto v35 = bch::compute_v35_gentx_outputs(
            tracker, tip.m_prev_hash, chain::bits_to_target(tip.m_min_header.m_bits),
            tip.m_subsidy, tip.m_address.m_data);
        std::vector<std::pair<std::vector<unsigned char>, uint64_t>> old_outs;
        for (size_t i = 0; i < v35.payouts.size(); ++i)
        {
            const auto& key = v35.payout_keys[i];
            auto s = core::address_to_script(std::string(key.begin(), key.end()));
            if (s.empty())
                s = key;
            old_outs.emplace_back(s, v35.payouts[i].second);
        }
        std::sort(old_outs.begin(), old_outs.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second < b.second;
            return a.first < b.first;
        });
        // prefix (version, input, coinbase: 50 bytes) | count | payouts |
        // donation (76 bytes) + OP_RETURN (55 bytes incl. locktime) from the real gentx.
        const auto real = unhex(expected_raw);
        std::vector<unsigned char> old_tx(real.begin(), real.begin() + 50);
        old_tx.push_back(static_cast<unsigned char>(old_outs.size() + 2));
        for (const auto& [s, a] : old_outs)
        {
            for (int b = 0; b < 8; ++b) old_tx.push_back(static_cast<unsigned char>((a >> (8 * b)) & 0xff));
            old_tx.push_back(static_cast<unsigned char>(s.size()));
            old_tx.insert(old_tx.end(), s.begin(), s.end());
        }
        old_tx.insert(old_tx.end(), real.end() - (76 + 55), real.end());
        const uint256 old_txid = Hash(std::span<const unsigned char>(old_tx.data(), old_tx.size()));
        CHECK(old_txid.GetHex() == "70ea74deb796fbcc7e5e3b9650b6193d3387cda72c6c9f9d18749ebd6040ad68",
              "the deployed rule's txid (what the live node expected), got " << old_txid.GetHex());
    });
    CHECK(ran, "tip share not found in the tracker");
}

const std::string X_Q = "qzkudacn5t5uye5suyrrnvdxt3x6pthfgcqexjz6t6";
const std::string X_P = "bitcoincash:qzkudacn5t5uye5suyrrnvdxt3x6pthfgcqexjz6t6";
const std::string X_L = "1GqrFXaSRVxc8SnWag1teZ7yvXTMZvsmTB";
const std::string X_SCRIPT = "76a914adc6f713a2e9c26690e10639b1a65c4da0aee94688ac";
constexpr uint32_t B1 = 0x197d7a24, B2 = 0x1a0e88af;

std::vector<Row> dup_rows()
{
    return {
        {B1, 0, X_Q}, {B1, 0, X_L}, {B1, 50, X_P}, {B2, 0, X_L},
        {B1, 0, "3GKp5kSFoNF5pNtbtFg9HCYUMoW1LM8uJA"},          // tie with the next row
        {B1, 0, "qqkhp32tj4w28ytwy5d3nqylnjznpnn9xgfntddexd"},  //   (string order != script order)
        {B1, 0, "1Kz5QaUPDtKrj5SqW5tFkn7WZh8LmQaQi4"},          // python donation_address
        {B1, 0, "qr4zpqdj3jnzpth8ph28wqnd89hqrfkeaux7p8hyw5"},  // the tip's own address
        {B1, 0, X_L}, {B2, 0, X_Q},
        {B1, 25, "16mN1NkJNE9dL2JyFsBRwGuyRYo4zFiEd5"},
        {B1, 0, X_P},
    };
}

void TwoAddressesOneScriptStaySeparate()
{
    bch::ShareTracker tracker;
    build(tracker, dup_rows());   // 12 rows, the last with no parent (chain start)

    // python rule (tools/verify_gentx.py PY mode, donation_address = the real string)
    const std::string python_raw =
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff04036df00effffffff09"
        "8e4bd701000000001976a9143f3c776fe4917f71940f6f43bca9811c64cf0df388ac"
        "9979d7010000000017a914a08744576dd18836ef25929eeaf29a511817425587"
        "9979d701000000001976a9142d70c54b955ca3916e251b19809f9c8530ce653288ac"
        "0760e701000000001976a914adc6f713a2e9c26690e10639b1a65c4da0aee94688ac"
        "b653ef01000000001976a914ea2081b28ca620aee70dd477026d396e01a6d9ef88ac"
        "1d97ae03000000001976a914adc6f713a2e9c26690e10639b1a65c4da0aee94688ac"
        "a1d9be03000000001976a914adc6f713a2e9c26690e10639b1a65c4da0aee94688ac"
        "bf03d80100000000434104ffd03de44a6e11b9917f3a29f9443283d9871c9d743ef30d5eddcd37094b64d1b3d8090496b53256786bf5c82932ec23c3b74d9f05a6f95a8b5529352656664bac"
        "00000000000000002a6a28c1f40c506a15b288006ff8af4d91c16ec31cd039cfdb588193506e100598e21b000000001f000000"
        "00000000";
    bool ran = false;
    with_tip(tracker, [&](const bch::PaddingBugfixShare& tip) {
        ran = true;
        std::vector<unsigned char> bytes;
        const uint256 txid = bch::generate_share_transaction(tip, tracker, false, false, &bytes);
        CHECK(txid.GetHex() == "ffddab278a24f2d0402f5a49bcaa3b65254bf47309a0eeedcbb3719d75d18934",
              "python txid, got " << txid.GetHex());
        CHECK(hex(bytes) == python_raw, "gentx bytes differ from the python rule:\n  got " << hex(bytes));

        auto v35 = bch::compute_v35_gentx_outputs(
            tracker, tip.m_prev_hash, chain::bits_to_target(tip.m_min_header.m_bits),
            tip.m_subsidy, tip.m_address.m_data);
        size_t x_outputs = 0;
        std::map<std::string, uint64_t> by_key;
        for (size_t i = 0; i < v35.payouts.size(); ++i)
        {
            if (hex(v35.payouts[i].first) == X_SCRIPT) ++x_outputs;
            by_key[std::string(v35.payout_keys[i].begin(), v35.payout_keys[i].end())] = v35.payouts[i].second;
        }
        CHECK(x_outputs == 3, "one script under three strings must be three outputs, got " << x_outputs);
        CHECK(by_key.count(X_Q) && by_key.count(X_P) && by_key.count(X_L), "each string has its own output");
        CHECK(!by_key.count("1Kz5QaUPDtKrj5SqW5tFkn7WZh8LmQaQi4"),
              "python's donation_address is paid inside the donation output");
        CHECK(v35.donation_amount == 30933951, "donation " << v35.donation_amount);

        // The script-keyed read model (dashboard / generic stratum map) sums the
        // three strings' python amounts for script X; no finder fee there.
        auto payouts = tracker.get_v35_expected_payouts(
            tip.m_prev_hash, chain::bits_to_target(tip.m_min_header.m_bits), tip.m_subsidy,
            bch::PoolConfig::get_donation_script(35));
        const uint64_t x_sum = by_key[X_Q] + by_key[X_P] + by_key[X_L];
        CHECK(static_cast<uint64_t>(payouts[unhex(X_SCRIPT)]) == x_sum,
              "script X total " << static_cast<uint64_t>(payouts[unhex(X_SCRIPT)]) << " != " << x_sum);
        CHECK(!payouts.count(unhex("76a914d03da6fca390166d020be0e7c28ac8cc70f5840388ac")),
              "no P2PKH output for the donation_address string");
    });
    CHECK(ran, "tip share not found in the tracker");
}

void LocalShareIsVerifiable()
{
    bch::ShareTracker tracker;
    const auto rows = dup_rows();
    build(tracker, rows, /*with_tip=*/false);
    const uint256 prev = u256(kParentHash);

    bch::coin::SmallBlockHeaderType hdr;
    hdr.m_version = 0x20000000;
    hdr.m_previous_block = u256("000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708");
    hdr.m_timestamp = static_cast<uint32_t>(std::time(nullptr));
    hdr.m_bits = kBlockBits;
    const BaseScript coinbase(std::vector<unsigned char>{0x03, 0x6e, 0xf0, 0x0e, 0x04, 'k', 'a', 't', '!'});
    constexpr uint32_t kEasyBits = 0x207fffff;   // share target ~2^255: about half the nonces pass

    // Script X: our own share writes its legacy form, which python keys
    // together with the window's 1Gqr... string and apart from the q... ones.
    const auto script = unhex(X_SCRIPT);
    uint256 created;
    for (uint32_t nonce = 0; nonce < 128 && created.IsNull(); ++nonce)
    {
        hdr.m_nonce = nonce;
        created = bch::create_local_share_v35(
            tracker, hdr, coinbase, kSubsidy, prev, {}, script, /*donation*/ 66,
            bch::StaleInfo::none, false, {}, {}, uint256(), kEasyBits, kEasyBits);
    }
    REQUIRE(!created.IsNull(), "create_local_share_v35 produced no share in 128 nonces");

    bool ran = false;
    tracker.chain.get_share(created).invoke([&](auto* obj) {
        using ST = std::remove_pointer_t<decltype(obj)>;
        if constexpr (std::is_same_v<ST, bch::PaddingBugfixShare>)
        {
            ran = true;
            const std::string addr(obj->m_address.m_data.begin(), obj->m_address.m_data.end());
            CHECK(addr == X_L, "own share address: python script2_to_address form " << X_L << ", got " << addr);
            CHECK(hex(bch::get_share_script(obj)) == X_SCRIPT, "own share address round-trips to its script");
            uint256 verified;
            try {
                verified = bch::verify_share(*obj, tracker);
            } catch (const std::exception& e) {
                CHECK(false, "verify_share of our own share threw: " << e.what());
            }
            CHECK(verified == created, "recomputed share hash " << verified.GetHex()
                                       << " != created " << created.GetHex());
        }
    });
    CHECK(ran, "created share is not a v35 share");

    // P2WPKH has no v35 address form: refuse to mint.
    std::vector<unsigned char> p2wpkh = {0x00, 0x14};
    p2wpkh.insert(p2wpkh.end(), 20, 0x42);
    // The refusal comes before the PoW check, so one call settles it.
    hdr.m_nonce = 1000;
    const uint256 refused = bch::create_local_share_v35(
        tracker, hdr, coinbase, kSubsidy, prev, {}, p2wpkh, 66,
        bch::StaleInfo::none, false, {}, {}, uint256(), kEasyBits, kEasyBits);
    CHECK(refused.IsNull(), "a P2WPKH payout must not be minted into a v35 share");
}

// #2250: a share's stale_info byte is committed by its ref_hash. Our own
// share minted with 253 (orphan) or 254 (doa) carries the byte and passes
// verify_share(); the same share with any other byte does not (the rebuilt
// gentx no longer matches the header the share's hash commits to).
void LocalShareCommitsItsStaleInfo()
{
    const std::pair<bch::StaleInfo, bch::StaleInfo> cases[] = {
        {bch::StaleInfo::orphan, bch::StaleInfo::none},
        {bch::StaleInfo::doa,    bch::StaleInfo::orphan},
    };
    for (const auto& [minted_byte, other_byte] : cases)
    {
        bch::ShareTracker tracker;
        build(tracker, dup_rows(), /*with_tip=*/false);
        const uint256 prev = u256(kParentHash);

        bch::coin::SmallBlockHeaderType hdr;
        hdr.m_version = 0x20000000;
        hdr.m_previous_block = u256("000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708");
        hdr.m_timestamp = static_cast<uint32_t>(std::time(nullptr));
        hdr.m_bits = kBlockBits;
        const BaseScript coinbase(std::vector<unsigned char>{0x03, 0x6e, 0xf0, 0x0e, 0x04, 's', 't', 'l', '!'});
        constexpr uint32_t kEasyBits = 0x207fffff;

        uint256 created;
        for (uint32_t nonce = 0; nonce < 128 && created.IsNull(); ++nonce)
        {
            hdr.m_nonce = nonce;
            created = bch::create_local_share_v35(
                tracker, hdr, coinbase, kSubsidy, prev, {}, unhex(X_SCRIPT), /*donation*/ 66,
                minted_byte, false, {}, {}, uint256(), kEasyBits, kEasyBits);
        }
        REQUIRE(!created.IsNull(), "create_local_share_v35 produced no share in 128 nonces");

        bool ran = false;
        tracker.chain.get_share(created).invoke([&](auto* obj) {
            using ST = std::remove_pointer_t<decltype(obj)>;
            if constexpr (std::is_same_v<ST, bch::PaddingBugfixShare>)
            {
                ran = true;
                CHECK(obj->m_stale_info == minted_byte,
                      "the share carries byte " << static_cast<int>(minted_byte));
                uint256 verified;
                try {
                    verified = bch::verify_share(*obj, tracker);
                } catch (const std::exception& e) {
                    CHECK(false, "verify_share threw on the share as minted: " << e.what());
                }
                CHECK(verified == created, "byte " << static_cast<int>(minted_byte)
                      << ": recomputed " << verified.GetHex() << " != created " << created.GetHex());

                ST other = *obj;
                other.m_stale_info = other_byte;
                bool refused = false;
                try {
                    refused = !(bch::verify_share(other, tracker) == created);
                } catch (const std::exception&) {
                    refused = true;
                }
                CHECK(refused, "the share with byte " << static_cast<int>(other_byte)
                      << " instead of " << static_cast<int>(minted_byte) << " still verifies");
            }
        });
        CHECK(ran, "created share is not a v35 share");
    }
}

constexpr uint32_t kJobShareBits = 0x207fffff;   // share target ~2^255: about half the nonces pass
constexpr uint16_t kJobDonation  = 66;           // the author donation (u16), on both sides

// #2250, end to end through the real BCHWorkSource. A share of ours lost the
// head race (a sibling of kParentHash, off the best chain), so the job the
// work source builds on kParentHash announces orphan (253):
//   ref_hash_fn picks the byte (bch::mint::job_stale_info) and commits it in
//   the job's ref_hash; build_connection_coinbase freezes it in the job
//   (snapshot.frozen_ref.stale_info); the JobSnapshot core builds from the
//   job carries it; mining_submit hands the job to create_share_fn, which
//   mints with create_local_share from the job's coinbase bytes (has_frozen).
// Checked: the minted share carries 253, its fields give the ref_hash the
// job's coinbase commits to, and verify_share() accepts it. The next job,
// built on that share, announces none. The DOA rule is the BCH oracle's
// on_time (p2poolBCH@6603b79 work.py:730, new_work_event :294-302):
//   - a solve on the job's previous share (still best) and BCH block (still
//     the tip) is on time;
//   - a peer share becomes best after a job on our share, the BCH block
//     unchanged: a solve on that job is dead on arrival, and the next job,
//     on the peer share, announces it as doa (254), not orphan (253);
//   - the BCH tip moves after a job on the best share, the best share
//     unchanged: a solve on that job is dead on arrival (header bytes 4..36
//     against the new tip); our share carrying the doa is on top of the best
//     share, so the next job announces none.
//
// Real: BCHWorkSource (template, coinbase, frozen fields, mining_submit),
// LocalStaleLedger, job_stale_info, solve_is_doa, create_local_share,
// verify_share, bch::ShareTracker over the v35 fixture window. Stand-ins:
// the ref_hash_fn, v35_outputs_fn and create_share_fn hooks make the calls
// that pool_entrypoint.hpp's hooks make, with the same arguments (those
// hooks are lambdas inside standup_pool_run, which needs the embedded
// daemon). They take no tracker lock, and the share target is pinned to an
// easy one, as BCH_DEMO_SHARE_BITS pins it. The node's best share
// (node.best_share_hash()) is a variable the case sets, as think() would. The
// JobSnapshot is filled as core::StratumServer fills it from the job
// (send_notify_work's job entry, then the submit snapshot).
void JobStaleInfoReachesTheMintedShare()
{
    const auto payout = unhex(X_SCRIPT);

    // Sharechain: the window and our previous share kParentHash, plus a
    // share of ours that lost the head race to it.
    bch::ShareTracker tracker;
    build(tracker, dup_rows(), /*with_tip=*/false);
    const uint256 prev = u256(kParentHash);
    REQUIRE(tracker.chain.contains(prev), "the parent share is not loaded");
    uint256 grandparent;
    tracker.chain.get_share(prev).invoke([&](auto* s) { grandparent = s->m_prev_hash; });
    const uint256 lost = row_hash(2250);
    {
        auto* s = new bch::PaddingBugfixShare(lost, grandparent);
        s->m_bits = B1;
        s->m_max_bits = B1;
        s->m_desired_version = 35;
        s->m_address.m_data.assign(X_L.begin(), X_L.end());
        s->m_min_header.m_bits = kBlockBits;
        tracker.add(s);
    }
    bch::mint::LocalStaleLedger ledger;
    ledger.record_mint(lost, /*doa=*/false, bch::StaleInfo::none);

    // BCH side: a synced synthetic header chain (minable PoW), an empty
    // mempool, the real work source.
    const uint256 root = u256(std::string(59, '0') + "22500");
    constexpr uint32_t kRootHeight = 955700;
    const uint32_t root_time = static_cast<uint32_t>(std::time(nullptr)) - 60 - 10 * 600;
    bch::coin::HeaderChain headers(
        bch::test::minable_params(kRootHeight, root, root_time, root_time - 3600));
    REQUIRE(headers.init(), "header chain init failed");
    const auto blocks = bch::test::synth_chain(headers.params(), kRootHeight, root, root_time,
                                               10, 600, /*salt=*/50);
    REQUIRE(headers.add_headers(bch::test::headers_of(blocks)) == 10, "the synthetic headers were not stored");
    bch::coin::Mempool mempool;
    bch::stratum::BCHWorkSource ws(headers, mempool, /*is_testnet=*/false,
                                   [](const std::vector<unsigned char>&, uint32_t) { return true; });

    // pool_entrypoint.hpp v35_outputs_fn: the outputs the verifier rebuilds.
    ws.set_v35_outputs_fn(
        [&tracker](const uint256& prev_share_hash, const uint256& block_target, uint64_t subsidy,
                   const std::vector<unsigned char>& payout_script)
            -> std::vector<std::pair<std::vector<unsigned char>, uint64_t>>
        {
            const std::string addr = bch::v35_share_address_for_script(payout_script);
            if (addr.empty())
                throw std::invalid_argument("payout script has no v35 address form");
            auto v35 = bch::compute_v35_gentx_outputs(
                tracker, prev_share_hash, block_target, subsidy,
                std::vector<unsigned char>(addr.begin(), addr.end()));
            auto outs = std::move(v35.payouts);
            outs.emplace_back(bch::PoolConfig::get_donation_script(int64_t(35)), v35.donation_amount);
            return outs;
        });

    // pool_entrypoint.hpp ref_hash_fn: the byte, then the chain walk off the
    // previous share, then the ref_hash.
    ws.set_ref_hash_fn(
        [&tracker, &ledger](const uint256& prev_share_hash, const std::vector<unsigned char>& scriptSig,
                            const std::vector<unsigned char>& payout_script, uint64_t subsidy,
                            uint32_t /*block_bits*/, uint32_t timestamp) -> core::stratum::RefHashResult
        {
            bch::RefHashParams p;
            p.prev_share         = prev_share_hash;
            p.coinbase_scriptSig = scriptSig;
            p.share_nonce        = 0;
            p.subsidy            = subsidy;
            p.donation           = kJobDonation;
            p.desired_version    = 36;
            p.has_segwit         = false;
            p.timestamp          = timestamp;
            p.address            = bch::v35_share_address_for_script(payout_script);
            p.bits               = kJobShareBits;
            p.max_bits           = kJobShareBits;
            p.stale_info = static_cast<uint8_t>(
                bch::mint::job_stale_info(ledger, tracker.chain, prev_share_hash));
            tracker.chain.get_share(prev_share_hash).invoke([&](auto* s) {
                using ST = std::remove_pointer_t<decltype(s)>;
                p.share_version = ST::version;
                p.absheight = s->m_absheight + 1;
                if (p.timestamp <= s->m_timestamp)
                    p.timestamp = s->m_timestamp + 1;
                p.abswork = s->m_abswork + uint128(chain::target_to_average_attempts(
                    chain::bits_to_target(p.bits)).GetLow64());
            });
            auto [prev_height, last] = tracker.chain.get_height_and_last(prev_share_hash);
            if (last.IsNull() && prev_height < 99) {
                p.far_share_hash = uint256();
            } else {
                try {
                    p.far_share_hash = tracker.chain.get_nth_parent_key(prev_share_hash, 99);
                } catch (const std::exception&) {
                    p.far_share_hash = uint256();
                }
            }

            core::stratum::RefHashResult r;
            r.share_version   = p.share_version;
            r.desired_version = p.desired_version;
            r.bits            = p.bits;
            r.max_bits        = p.max_bits;
            r.timestamp       = p.timestamp;
            r.absheight       = p.absheight;
            r.abswork         = p.abswork;
            r.far_share_hash  = p.far_share_hash;
            r.stale_info      = p.stale_info;
            const auto rh = bch::compute_ref_hash_for_work(p);
            r.ref_hash         = rh.first;
            r.last_txout_nonce = rh.second;
            return r;
        });

    // The node's best share (node.best_share_hash()): the job's previous
    // share until the case moves it, as think() would.
    uint256 best = prev;

    // pool_entrypoint.hpp create_share_fn: the header fields (the previous
    // block copied from bytes 4..36), the best share and the DOA verdict, the
    // job's frozen byte, the mint, the ledger record.
    std::vector<bool> doa_verdicts;   // one per submit that reached create_share_fn
    std::vector<uint256> minted;
    ws.set_create_share_fn(
        [&](const std::vector<unsigned char>& full_coinbase, const std::vector<uint8_t>& header_80b,
            const core::stratum::JobSnapshot& job, const std::vector<unsigned char>& payout_script) -> uint256
        {
            if (header_80b.size() != 80)
                return uint256();
            auto le32 = [&](size_t at) {
                return uint32_t(header_80b[at]) | uint32_t(header_80b[at + 1]) << 8
                     | uint32_t(header_80b[at + 2]) << 16 | uint32_t(header_80b[at + 3]) << 24;
            };
            bch::coin::SmallBlockHeaderType min_header;
            min_header.m_version = le32(0);
            std::memcpy(min_header.m_previous_block.data(), header_80b.data() + 4, 32);
            min_header.m_timestamp = le32(68);
            min_header.m_bits      = le32(72);
            min_header.m_nonce     = le32(76);

            const uint256 best_now = best;
            const bool solve_doa = bch::mint::solve_is_doa(
                job.prev_share_hash, best_now,
                min_header.m_previous_block, ws.get_current_gbt_prevhash());
            doa_verdicts.push_back(solve_doa);
            const auto job_stale = static_cast<bch::StaleInfo>(job.frozen_ref.stale_info);

            // The coinbase input's scriptSig: version(4) vin-count(1)
            // prevout(36), then its one-byte length.
            if (full_coinbase.size() < 42 || full_coinbase[41] >= 0xfd
                || full_coinbase.size() < 42u + full_coinbase[41])
                return uint256();
            const BaseScript coinbase(std::vector<unsigned char>(
                full_coinbase.begin() + 42, full_coinbase.begin() + 42 + full_coinbase[41]));
            std::vector<uint256> branches;
            for (const auto& bhex : job.merkle_branches) {
                uint256 b;
                const auto bb = unhex(bhex);
                if (bb.size() == 32)
                    std::memcpy(b.data(), bb.data(), 32);
                branches.push_back(b);
            }

            const uint256 h = bch::create_local_share(
                tracker, min_header, coinbase, job.subsidy, job.prev_share_hash, branches, payout_script,
                kJobDonation, {}, job_stale, false, {}, {}, full_coinbase, uint256(),
                job.share_max_bits, job.share_bits,
                job.frozen_ref.absheight, job.frozen_ref.abswork, job.frozen_ref.far_share_hash,
                job.frozen_ref.timestamp, job.frozen_ref.merged_payout_hash, job.frozen_ref.bits != 0,
                job.frozen_ref.frozen_merkle_branches, uint256(), {},
                job.frozen_ref.share_version, 36);
            if (!h.IsNull()) {
                ledger.record_mint(h, solve_doa, job_stale);
                minted.push_back(h);
            }
            return h;
        });

    // A job built on `on` (BCHWorkSource), and the snapshot core::StratumServer
    // hands to mining_submit for it. Empty coinb1: the work source built none.
    const std::string en1 = "00000000";
    struct Issued { core::stratum::JobSnapshot job; std::string ntime; };
    auto issue = [&](const uint256& on) -> Issued {
        Issued out;
        const auto c = ws.build_connection_coinbase(on, en1, payout, {});
        if (c.coinb1.empty() || !c.snapshot.has_header)
            return out;
        const core::stratum::RefHashResult& r = c.snapshot.frozen_ref;
        core::stratum::JobSnapshot& j = out.job;
        j.coinb1          = c.coinb1;
        j.coinb2          = c.coinb2;
        j.gbt_prevhash    = c.snapshot.gbt_prevhash;
        j.nbits           = c.snapshot.block_nbits_hex;
        j.version         = c.snapshot.header_version;
        j.merkle_branches = c.snapshot.merkle_branches;
        j.tx_data         = c.snapshot.tx_data;
        j.prev_share_hash = on;
        j.subsidy         = c.snapshot.subsidy;
        j.share_bits      = core::stratum::pool_share_bits(r.bits, ws.get_share_bits());
        j.share_max_bits  = core::stratum::pool_share_bits(r.max_bits, ws.get_share_max_bits());
        j.block_nbits     = "03000001";   // a block target no hash meets: the share arm
        j.frozen_ref      = r;
        j.stale_info      = r.stale_info;
        j.has_payout      = true;
        j.payout_script   = payout;
        char ntime[9];
        std::snprintf(ntime, sizeof ntime, "%08x", static_cast<unsigned>(c.snapshot.curtime));
        out.ntime = ntime;
        return out;
    };
    // Submits until one solve meets the share target and reaches create_share_fn.
    auto submit = [&](const Issued& j, const char* en2, uint32_t first_nonce) {
        const size_t before = doa_verdicts.size();
        for (uint32_t n = first_nonce; n < first_nonce + 256 && doa_verdicts.size() == before; ++n) {
            char nonce[9];
            std::snprintf(nonce, sizeof nonce, "%08x", static_cast<unsigned>(n));
            (void)ws.mining_submit(X_L, "job-2250", en1, en2, j.ntime, nonce, "rid", {}, &j.job);
        }
        return doa_verdicts.size() == before + 1;
    };

    // The job, built on our previous share.
    const Issued first = issue(prev);
    REQUIRE(!first.job.coinb1.empty(), "the work source built no job");
    const core::stratum::RefHashResult& fr = first.job.frozen_ref;
    CHECK(fr.stale_info == static_cast<uint8_t>(bch::StaleInfo::orphan),
          "the job announces our orphan (253), got " << int(fr.stale_info));
    CHECK(fr.bits == kJobShareBits, "the job's share bits are ref_hash_fn's");
    REQUIRE(!fr.ref_hash.IsNull(), "the job has no ref_hash");
    // coinb1 ends with OP_RETURN PUSH_40 ref_hash; the 8-byte nonce slot follows.
    const auto cb1 = unhex(first.job.coinb1);
    REQUIRE(cb1.size() > 34, "coinb1 holds no commitment");
    CHECK(cb1[cb1.size() - 34] == 0x6a && cb1[cb1.size() - 33] == 0x28, "the commitment output");
    CHECK(std::equal(fr.ref_hash.data(), fr.ref_hash.data() + 32, cb1.end() - 32),
          "the job's coinbase commits to its ref_hash");

    REQUIRE(submit(first, "00000000", 0), "no solve met the share target in 256 nonces");
    REQUIRE(minted.size() == 1, "create_share_fn minted no share");
    const uint256 created = minted[0];
    CHECK(!doa_verdicts[0], "a solve on the best share and the BCH tip the job was built on is on time");

    bool ran = false;
    tracker.chain.get_share(created).invoke([&](auto* obj) {
        using ST = std::remove_pointer_t<decltype(obj)>;
        if constexpr (std::is_same_v<ST, bch::PaddingBugfixShare>)
        {
            ran = true;
            CHECK(obj->m_prev_hash == prev, "the share builds on the job's previous share");
            CHECK(obj->m_stale_info == bch::StaleInfo::orphan,
                  "the minted share carries 253, got " << int(static_cast<uint8_t>(obj->m_stale_info)));

            // The ref_hash the share's fields give is the one the job committed to.
            bch::RefHashParams q;
            q.share_version      = ST::version;
            q.prev_share         = obj->m_prev_hash;
            q.coinbase_scriptSig = obj->m_coinbase.m_data;
            q.share_nonce        = obj->m_nonce;
            q.address.assign(obj->m_address.m_data.begin(), obj->m_address.m_data.end());
            q.subsidy            = obj->m_subsidy;
            q.donation           = obj->m_donation;
            q.stale_info         = static_cast<uint8_t>(obj->m_stale_info);
            q.desired_version    = obj->m_desired_version;
            q.far_share_hash     = obj->m_far_share_hash;
            q.max_bits           = obj->m_max_bits;
            q.bits               = obj->m_bits;
            q.timestamp          = obj->m_timestamp;
            q.absheight          = obj->m_absheight;
            q.abswork            = obj->m_abswork;
            CHECK(bch::compute_ref_hash_for_work(q).first == fr.ref_hash,
                  "the share's ref_hash is the one the job committed to");

            uint256 verified;
            try {
                verified = bch::verify_share(*obj, tracker);
            } catch (const std::exception& e) {
                CHECK(false, "verify_share threw on the minted share: " << e.what());
            }
            CHECK(verified == created, "recomputed " << verified.GetHex() << " != created " << created.GetHex());
        }
    });
    CHECK(ran, "the minted share is not a v35 share");

    // think() elects our share. The next job, on it, announces none: the
    // orphan is announced.
    best = created;
    const Issued on_ours = issue(created);
    REQUIRE(!on_ours.job.coinb1.empty(), "the work source built no job on our share");
    CHECK(on_ours.job.frozen_ref.stale_info == 0,
          "the orphan is announced: the next job announces none, got "
          << int(on_ours.job.frozen_ref.stale_info));

    // A peer share on ours becomes best after that job; the BCH block is
    // unchanged. A solve on the job is dead on arrival (work.py:302).
    const uint256 peer = row_hash(2251);
    {
        auto* s = new bch::PaddingBugfixShare(peer, created);
        s->m_bits = B1;
        s->m_max_bits = B1;
        s->m_desired_version = 35;
        s->m_address.m_data.assign(X_L.begin(), X_L.end());
        s->m_min_header.m_bits = kBlockBits;
        tracker.chain.get_share(created).invoke([&](auto* c) {
            s->m_absheight = c->m_absheight + 1;
            s->m_timestamp = c->m_timestamp + 1;
            s->m_abswork   = c->m_abswork;
        });
        tracker.add(s);
    }
    best = peer;
    CHECK(ws.get_current_gbt_prevhash() == on_ours.job.gbt_prevhash, "the BCH tip is still the job's block");
    REQUIRE(submit(on_ours, "00000001", 0x1000), "no solve on our share's job met the share target in 256 nonces");
    CHECK(doa_verdicts.back(), "a solve on a job built before a peer share became best is dead on arrival");
    REQUIRE(minted.size() == 2, "create_share_fn minted no share on our share's job");

    // That share is a sibling of the peer share, off the best chain: the next
    // job, on the peer share, announces it as doa (254), not orphan (253).
    const Issued on_peer = issue(peer);
    REQUIRE(!on_peer.job.coinb1.empty(), "the work source built no job on the peer share");
    CHECK(on_peer.job.frozen_ref.stale_info != static_cast<uint8_t>(bch::StaleInfo::orphan),
          "a share that lost to a peer share that became best after its job is no orphan (253)");
    CHECK(on_peer.job.frozen_ref.stale_info == static_cast<uint8_t>(bch::StaleInfo::doa),
          "the next job announces the doa (254), got " << int(on_peer.job.frozen_ref.stale_info));

    // The BCH tip moves after that job; the best share is unchanged. A solve
    // on the job is dead on arrival (work.py:296-300).
    const auto& tip = blocks.back();
    const auto newer = bch::test::synth_chain(headers.params(), tip.height, tip.hash,
                                              tip.block.m_timestamp, 1, 30, /*salt=*/51);
    REQUIRE(headers.add_headers(bch::test::headers_of(newer)) == 1, "the BCH tip did not move");
    CHECK(ws.get_current_gbt_prevhash() == newer.back().hash.GetHex(), "the work source's tip is the new block");
    CHECK(best == on_peer.job.prev_share_hash, "the best share is still the job's previous share");
    REQUIRE(submit(on_peer, "00000002", 0x2000), "no solve on the peer share's job met the share target in 256 nonces");
    CHECK(doa_verdicts.back(), "a solve on the job after the BCH block changed is dead on arrival");
    CHECK(minted.size() == 3, "create_share_fn minted no share on the peer share's job");

    // Our share carrying the doa sits on top of the best share (on chain,
    // election pending): the next job announces none.
    const Issued after = issue(peer);
    REQUIRE(!after.job.coinb1.empty(), "the work source built no job on the new BCH block");
    CHECK(after.job.frozen_ref.stale_info == 0,
          "the doa is announced: the next job announces none, got " << int(after.job.frozen_ref.stale_info));
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchV35Gentx."
              << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_v35_gentx_kat_checks()
{
    g_failures = 0;
    run_case("RealShareGentxMatchesPublicNode", RealShareGentxMatchesPublicNode);
    run_case("TwoAddressesOneScriptStaySeparate", TwoAddressesOneScriptStaySeparate);
    run_case("LocalShareIsVerifiable", LocalShareIsVerifiable);
    run_case("LocalShareCommitsItsStaleInfo", LocalShareCommitsItsStaleInfo);
    run_case("JobStaleInfoReachesTheMintedShare", JobStaleInfoReachesTheMintedShare);
    return g_failures;
}
