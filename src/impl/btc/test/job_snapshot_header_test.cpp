// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A BTC job's header and coinbase are one template's.
//
// build_connection_coinbase freezes the header fields (previousblockhash,
// version, bits, curtime, height) from the template the coinbase was built
// on (WorkSnapshot::has_header), and the stratum session serves them in place
// of its own earlier template read. When the tip moves between that read and
// the build, the job still pairs the coinbase's height (BIP34) with its
// parent. The BTC stratum config sets require_job_snapshot: a job without
// that snapshot (no template yet) is held, never served with another
// template's header or a stub coinbase. A template with no transaction has
// no branches, and its won block's merkle root is the coinbase's txid.
// Regtest headers mined here.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/template_other_txs.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/bip34_height.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <cstdint>
#include <ctime>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

// Mine `n` regtest headers onto `chain`, the last one a minute ago. Returns
// their hashes, index i = height i + 1.
std::vector<uint256> mine(btc::coin::HeaderChain& chain, uint32_t n)
{
    std::vector<uint256> hashes;
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    uint256 prev = chain.tip()->block_hash;
    for (uint32_t i = 0; i < n; ++i) {
        btc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = prev;
        h.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        h.m_timestamp = now - 60 - (n - 1 - i) * 600;
        h.m_bits = 0x207fffff;   // regtest powLimit
        h.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(h.m_bits);
        while (!(btc::coin::block_hash(h) <= limit))
            ++h.m_nonce;
        EXPECT_TRUE(chain.add_header(h)) << "header " << i + 1;
        prev = btc::coin::block_hash(h);
        hashes.push_back(prev);
    }
    return hashes;
}

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

std::unique_ptr<btc::stratum::BTCWorkSource> work_source(
    btc::coin::HeaderChain& chain, btc::coin::Mempool& pool,
    std::shared_ptr<std::vector<unsigned char>> won = std::make_shared<std::vector<unsigned char>>())
{
    auto ws = std::make_unique<btc::stratum::BTCWorkSource>(
        chain, pool, /*is_testnet=*/false, [won](const std::vector<unsigned char>& block, uint32_t) {
            *won = block;
            return true;
        });
    ws->set_donation_script(p2pkh(0xd0));
    ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{{p2pkh(0x01), static_cast<double>(subsidy)}};
    });
    ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                           uint64_t, uint32_t, uint32_t, bool, const std::vector<uint256>&, const uint256&,
                           const std::vector<unsigned char>&, const btc::stratum::BTCWorkSource::MergedScripts&) {
        core::stratum::RefHashResult r;
        r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
        return r;
    });
    return ws;
}

// The coinbase's BIP34 height push, read from coinb1: version (4), one input
// (1), its null prevout (36), the scriptSig's length (1 byte here) and the
// push at the scriptSig's start.
std::vector<unsigned char> height_push_of(const std::string& coinb1_hex, size_t push_len)
{
    const auto b = ParseHex(coinb1_hex);
    const size_t at = 4 + 1 + 36 + 1;
    if (b.size() < at + push_len)
        return {};
    return std::vector<unsigned char>(b.begin() + at, b.begin() + at + push_len);
}

}  // namespace

// The tip moves between the session's template read and the coinbase's
// build: the snapshot's header is the coinbase's template, not the earlier
// read.
TEST(BtcJobSnapshot, TheJobsHeaderIsTheTemplateOfItsCoinbase)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    const auto first = mine(chain, 20);
    btc::coin::Mempool pool;
    auto ws = work_source(chain, pool);

    const auto read = ws->get_current_work_template();   // the session's read: height 21
    ASSERT_EQ(read.value("height", 0), 21);
    ASSERT_EQ(read.value("previousblockhash", std::string()), first.back().GetHex());

    const auto next = mine(chain, 1);   // the tip moves; the work source sees a new generation
    ws->bump_work_generation();
    const auto t0  = static_cast<uint32_t>(std::time(nullptr));
    const auto cbr = ws->build_connection_coinbase(uint256(), "00000000", p2pkh(0x02), {});
    const auto t1  = static_cast<uint32_t>(std::time(nullptr));
    ASSERT_FALSE(cbr.held) << cbr.held_reason;
    ASSERT_FALSE(cbr.coinb1.empty());

    const auto tmpl = ws->get_current_work_template();   // the coinbase's template: height 22
    const auto& s = cbr.snapshot;
    EXPECT_TRUE(s.has_header);
    EXPECT_EQ(s.height, 22u);
    EXPECT_EQ(s.gbt_prevhash, next.back().GetHex());
    EXPECT_NE(s.gbt_prevhash, read.value("previousblockhash", std::string()));
    EXPECT_EQ(s.header_version, static_cast<uint32_t>(tmpl.value("version", 0)));
    EXPECT_EQ(s.block_nbits_hex, tmpl.value("bits", std::string()));
    EXPECT_LE(t0, s.curtime);
    EXPECT_LE(s.curtime, t1);
    EXPECT_GE(s.curtime, static_cast<uint32_t>(tmpl.value("mintime", int64_t{0})));

    // The coinbase's height is the header's: its parent's height + 1.
    const auto push = btc::stratum::bip34_height_push(s.height);
    EXPECT_EQ(height_push_of(cbr.coinb1, push.size()), std::vector<unsigned char>(push.begin(), push.end()));
}

// No template (the header chain has no tip): the job is held and carries no
// snapshot, and the BTC config holds any job without one.
TEST(BtcJobSnapshot, AJobWithoutASnapshotIsHeld)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());   // not initialised: no tip
    btc::coin::Mempool pool;
    auto ws = work_source(chain, pool);
    EXPECT_TRUE(ws->get_stratum_config().require_job_snapshot);

    ASSERT_TRUE(ws->get_current_work_template().empty());
    const auto cbr = ws->build_connection_coinbase(uint256(), "00000000", p2pkh(0x02), {});
    EXPECT_TRUE(cbr.held);
    EXPECT_TRUE(cbr.coinb1.empty());
    EXPECT_FALSE(cbr.snapshot.has_header);
}

// A template with no transaction: the snapshot's branch list is empty, and
// the block won with the job (header fields from the snapshot) has the
// coinbase alone, its txid the merkle root.
TEST(BtcJobSnapshot, AnEmptyTemplatesBlockRootIsTheCoinbase)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    mine(chain, 20);
    btc::coin::Mempool pool;   // no transaction
    auto won = std::make_shared<std::vector<unsigned char>>();
    auto ws = work_source(chain, pool, won);

    const auto cbr = ws->build_connection_coinbase(uint256(), "0a0b0c0d", p2pkh(0x02), {});
    ASSERT_FALSE(cbr.held) << cbr.held_reason;
    ASSERT_TRUE(cbr.snapshot.has_header);
    EXPECT_TRUE(cbr.snapshot.merkle_branches.empty());

    core::stratum::JobSnapshot j;
    j.coinb1          = cbr.coinb1;
    j.coinb2          = cbr.coinb2;
    j.gbt_prevhash    = cbr.snapshot.gbt_prevhash;
    j.version         = cbr.snapshot.header_version;
    j.nbits           = "2100ffff";
    j.block_nbits     = "2100ffff";   // every digest is a block
    j.share_bits      = 0x2100ffffu;
    j.merkle_branches = cbr.snapshot.merkle_branches;
    j.tx_data         = cbr.snapshot.tx_data;
    j.segwit_active   = cbr.snapshot.segwit_active;
    const auto res = ws->mining_submit("1BitcoinEaterAddressDontSendf59kuE", "job", "0a0b0c0d", "00000001",
                                       "60000000", "00000000", "rid", {}, &j);
    ASSERT_TRUE(res.is_boolean() && res.get<bool>()) << res.dump();
    ASSERT_GT(won->size(), 81u);
    const std::vector<unsigned char>& block = *won;
    EXPECT_EQ(block[80], 0x01) << "one transaction: the coinbase";
    const auto coinbase = btc::coin::deserialize_template_tx(
        HexStr(std::span<const unsigned char>(block.data() + 81, block.size() - 81)));
    const uint256 txid = btc::coin::compute_txid(coinbase);
    EXPECT_EQ(HexStr(std::span<const unsigned char>(block.data() + 36, 32)),
              HexStr(std::span<const unsigned char>(txid.data(), 32)));
}
