// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A segwit-activated BTC share (version >= 33) whose segwit_data is the
// reference's none-value, {txid_merkle_link: {branch: [], index: 0},
// wtxid_merkle_root: 2**256-1}, is rejected, as the reference does
// (p2pool@ece15b03f data.py:104, :458; p2pool-merged-v36@1589eaa1
// data.py:831, :1495; networks/bitcoin.py:35 SEGWIT_ACTIVATION_VERSION = 33).
// A coinbase-only job's segwit_data ({[], 0}, root 0) and every other
// segwit_data stay accepted.
//
// The none-value's wire bytes come from the reference's pack types, not from
// the code under test: ListType(IntType(256)) writes the empty branch as
// varint 0, the index is IntType(0) (not on the wire), the root is
// IntType(256) (32 bytes).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/pack.hpp>
#include <core/uint256.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_types.hpp>
#include <sharechain/share.hpp>

#include <exception>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace
{

const std::string kRefused = "share segwit_data is the none-value";

// A mainnet P2PKH address that both V34 and V35 shares can pay
// (v35_address_test, "p2pkh").
const std::string kAddress = "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF";

uint256 all_ones()
{
    uint256 r;
    r.SetHex(std::string(64, 'f'));
    return r;
}

btc::SegwitData segwit(std::vector<uint256> branch, const uint256& root)
{
    btc::MerkleLink link;
    link.m_branch = std::move(branch);
    return btc::SegwitData{link, root};
}

btc::SegwitData none_value() { return segwit({}, all_ones()); }

// A share that share_init_verify(check_pow=false) accepts, with every field it
// reads set.
template <typename S>
S make_share(const btc::SegwitData& sd)
{
    S s;
    s.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    s.m_nonce = 0;
    s.m_subsidy = 0;
    s.m_donation = 0;
    s.m_desired_version = S::version;
    s.m_max_bits = 0;
    s.m_bits = 0;
    s.m_timestamp = 0;
    s.m_absheight = 0;
    s.m_last_txout_nonce = 0;
    s.m_hash_link.m_state.m_data.assign(32, 0x00);
    s.m_hash_link.m_length = 0;
    if constexpr (requires { s.m_address; })
        s.m_address.m_data.assign(kAddress.begin(), kAddress.end());
    s.m_segwit_data = sd;
    return s;
}

template <typename S>
std::string init_error(const S& share)
{
    try {
        btc::share_init_verify(share, /*check_pow=*/false);
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
}

// Calls f(version, share_init_verify error) for one share of every
// segwit-activated BTC share version carrying sd.
template <typename F>
void each_segwit_version(const btc::SegwitData& sd, F&& f)
{
    f(33, init_error(make_share<btc::NewShare>(sd)));
    f(34, init_error(make_share<btc::SegwitMiningShare>(sd)));
    f(35, init_error(make_share<btc::PaddingBugfixShare>(sd)));
    f(36, init_error(make_share<btc::MergedMiningShare>(sd)));
}

} // namespace

TEST(BtcSegwitNoneValue, IsRejectedOnEverySegwitVersion)
{
    btc::PoolConfig::is_testnet = false;
    EXPECT_TRUE(btc::segwit_data_is_none_value(none_value()));
    each_segwit_version(none_value(), [](int version, const std::string& err) {
        EXPECT_EQ(err, kRefused) << "share version " << version;
    });
}

TEST(BtcSegwitNoneValue, CoinbaseOnlySegwitDataIsAccepted)
{
    btc::PoolConfig::is_testnet = false;
    // A job without transactions: empty branch, root 0 (the reference's
    // merkle_hash([0])). Present on both sides, not the none-value.
    const btc::SegwitData coinbase_only = segwit({}, uint256());
    EXPECT_FALSE(btc::segwit_data_is_none_value(coinbase_only));
    each_segwit_version(coinbase_only, [](int version, const std::string& err) {
        EXPECT_EQ(err, "") << "share version " << version;
    });
}

TEST(BtcSegwitNoneValue, OrdinarySegwitDataIsAccepted)
{
    btc::PoolConfig::is_testnet = false;
    const uint256 tx = uint256S("5ab1c3d2e4f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
    const uint256 root = uint256S("3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b");
    uint256 all_ones_but_one = all_ones();
    all_ones_but_one.data()[0] = 0xfe;

    struct Case { const char* name; btc::SegwitData sd; };
    const Case cases[] = {
        {"branch and root", segwit({tx}, root)},
        // Only the exact none-value is rejected: a branch with an all-ones
        // root, or an empty branch with a root one bit off, is not it.
        {"branch, all-ones root", segwit({tx}, all_ones())},
        {"empty branch, root one bit off", segwit({}, all_ones_but_one)},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        EXPECT_FALSE(btc::segwit_data_is_none_value(c.sd));
        each_segwit_version(c.sd, [](int version, const std::string& err) {
            EXPECT_EQ(err, "") << "share version " << version;
        });
    }
}

// The none-value written to the wire and read back from a share's bytes is
// still the none-value, and the loaded share is rejected.
TEST(BtcSegwitNoneValue, WireBytesReadBackAsTheNoneValue)
{
    btc::PoolConfig::is_testnet = false;

    PackStream sd_bytes = pack(none_value());
    const auto* p = reinterpret_cast<const unsigned char*>(sd_bytes.data());
    std::vector<unsigned char> want(33, 0xff);
    want[0] = 0x00;
    EXPECT_EQ(std::vector<unsigned char>(p, p + sd_bytes.size()), want);

    btc::ShareType sent;
    sent = new btc::PaddingBugfixShare(make_share<btc::PaddingBugfixShare>(none_value()));
    PackStream body = pack(sent);
    sent.destroy();

    chain::RawShare raw(35, body);
    btc::ShareType loaded = btc::load_share(raw, NetService{"kat", 0});
    bool read_as_none_value = false;
    std::string err = "not loaded as a V35 share";
    loaded.invoke([&](auto* s) {
        using T = std::remove_pointer_t<decltype(s)>;
        if constexpr (std::is_same_v<T, btc::PaddingBugfixShare>) {
            read_as_none_value = s->m_segwit_data.has_value()
                && btc::segwit_data_is_none_value(*s->m_segwit_data);
            err = init_error(*s);
        }
    });
    loaded.destroy();

    EXPECT_TRUE(read_as_none_value);
    EXPECT_EQ(err, kRefused);
}
