// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Without the pair hooks (set_pair_hooks), a job's build is byte-identical to
// the build on the tree without them (rides core_test).
//
// The same fixed jobs (two share versions, a genesis job and two prev
// shares, with and without a cached split) are built with pplns_fn and
// ref_hash_fn only. Their coinbase parts and every input the ref_hash hook
// received must equal, byte for byte, the values recorded from this same test
// body built on the tree before the pair hooks were added (recorded with
// C2POOL_RECORD_JOB_BUILD=1, which prints the values instead of comparing).
// The hook call counts are pinned too.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

namespace {

using core::MiningInterface;
using Split = std::map<std::vector<unsigned char>, double>;

struct LtcNode : public core::coin::ICoinNode {
    nlohmann::json work_data = {
        {"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
        {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
        {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
        {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})},
    };
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

std::vector<unsigned char> script(unsigned char b)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, b);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

std::string hex(const std::vector<unsigned char>& v)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    for (unsigned char b : v) {
        s += H[b >> 4];
        s += H[b & 0x0f];
    }
    return s;
}

uint256 h(const char* x)
{
    uint256 v;
    v.SetHex(x);
    return v;
}

// name -> value, recorded before the pair hooks existed.
const std::map<std::string, std::string> kRecorded = {
    // RECORDED-BEGIN
    {"v35/refresh_pplns_calls", "1"},
    {"v35/0:genesis/held", "0"},
    {"v35/0:genesis/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2fe5cd1ce8481ca0752cea6c4c68ca5913ba83f837feed4a553d5ed9a9286a914bffffffff040000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c3640787d01000000001976a914777777777777777777777777777777777777777788acc0798828010000001976a914d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d588ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v35/0:genesis/coinb2", "00000000"},
    {"v35/0:genesis/ref_inputs", "0000000000000000000000000000000000000000000000000000000000000000|0164082f6332706f6f6c2fe5cd1ce8481ca0752cea6c4c68ca5913ba83f837feed4a553d5ed9a9286a914b|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v35/0:genesis/calls", "1,1"},
    {"v35/1:0b/held", "0"},
    {"v35/1:0b/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64ffffffff060000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c3640787d01000000001976a914777777777777777777777777777777777777777788acc01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac00000000000000001976a914d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d588ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v35/1:0b/coinb2", "00000000"},
    {"v35/1:0b/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000b|0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v35/1:0b/calls", "1,2"},
    {"v35/2:0c/held", "0"},
    {"v35/2:0c/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64ffffffff060000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c3640787d01000000001976a914777777777777777777777777777777777777777788acc01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac00000000000000001976a914d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d588ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v35/2:0c/coinb2", "00000000"},
    {"v35/2:0c/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000c|0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v35/2:0c/calls", "2,3"},
    {"v35/3:0c/held", "0"},
    {"v35/3:0c/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64ffffffff060000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c3640787d01000000001976a914777777777777777777777777777777777777777788acc01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac00000000000000001976a914d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d588ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v35/3:0c/coinb2", "00000000"},
    {"v35/3:0c/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000c|0164082f6332706f6f6c2f6e43221a39ff98e17483c072fe7d814f96850cd7b12a113bda5e5fb99d4c5e64|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v35/3:0c/calls", "2,4"},
    {"v36/refresh_pplns_calls", "1"},
    {"v36/0:genesis/held", "0"},
    {"v36/0:genesis/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2fcae00f3525295dde90e955fba7eb628ced5d78d2afb3b745b62a79476f036a83ffffffff030000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c3600f2052a010000001976a914d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d688ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v36/0:genesis/coinb2", "00000000"},
    {"v36/0:genesis/ref_inputs", "0000000000000000000000000000000000000000000000000000000000000000|0164082f6332706f6f6c2fcae00f3525295dde90e955fba7eb628ced5d78d2afb3b745b62a79476f036a83|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v36/0:genesis/calls", "1,1"},
    {"v36/1:0b/held", "0"},
    {"v36/1:0b/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07afffffffff050000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36c01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac40787d01000000001976a914d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d688ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v36/1:0b/coinb2", "00000000"},
    {"v36/1:0b/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000b|0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07af|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v36/1:0b/calls", "1,2"},
    {"v36/2:0c/held", "0"},
    {"v36/2:0c/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07afffffffff050000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36c01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac40787d01000000001976a914d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d688ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v36/2:0c/coinb2", "00000000"},
    {"v36/2:0c/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000c|0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07af|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v36/2:0c/calls", "2,3"},
    {"v36/3:0c/held", "0"},
    {"v36/3:0c/coinb1", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2b0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07afffffffff050000000000000000266a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36c01bb875000000001976a914222222222222222222222222222222222222222288ac005ed0b2000000001976a914111111111111111111111111111111111111111188ac40787d01000000001976a914d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d688ac00000000000000002a6a285555555555555555555555555555555555555555555555555555555555555555"},
    {"v36/3:0c/coinb2", "00000000"},
    {"v36/3:0c/ref_inputs", "000000000000000000000000000000000000000000000000000000000000000c|0164082f6332706f6f6c2f36cbc88abe84c6a2e81b971109f5d1e64cc63f88e1b2d1ac645da88e854a07af|76a914777777777777777777777777777777777777777788ac|5000000000|545259519|1600000000|1|6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36|0000000000000000000000000000000000000000000000000000000000000000|0|0|-|-"},
    {"v36/3:0c/calls", "2,4"},
    // RECORDED-END
};

struct Rig {
    LtcNode ltc;
    MiningInterface mi{/*testnet=*/true};
    int pplns_calls = 0, ref_calls = 0;
    std::string ref_inputs;   // the last ref_hash call's inputs, as text

    Rig()
    {
        mi.set_coin_node(&ltc);
        mi.set_best_share_hash_fn([] { return h("0b"); });
        mi.set_pplns_fn([this](const uint256& best, const uint256&, uint64_t subsidy,
                               const std::vector<unsigned char>& don) -> Split {
            ++pplns_calls;
            if (best.IsNull())
                return {};
            return {{script(0x11), subsidy * 0.6}, {script(0x22), subsidy * 0.395}, {don, subsidy * 0.005}};
        });
        mi.set_ref_hash_fn([this](const uint256& prev, const std::vector<unsigned char>& sig,
                                  const std::vector<unsigned char>& payout, const core::stratum::PayoutKey&,
                                  uint64_t subsidy, uint32_t bits, uint32_t ts, bool segwit,
                                  const std::string& wc, const uint256& wr,
                                  const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& maddrs,
                                  const std::vector<uint256>& branches, const std::optional<uint16_t>& don,
                                  const std::optional<double>& diff) {
            ++ref_calls;
            ref_inputs = prev.GetHex() + "|" + hex(sig) + "|" + hex(payout) + "|" + std::to_string(subsidy) + "|"
                + std::to_string(bits) + "|" + std::to_string(ts) + "|" + (segwit ? "1" : "0") + "|" + wc + "|"
                + wr.GetHex() + "|" + std::to_string(maddrs.size()) + "|" + std::to_string(branches.size()) + "|"
                + (don ? std::to_string(*don) : "-") + "|" + (diff ? std::to_string(*diff) : "-");
            MiningInterface::RefHashResult r;
            r.ref_hash.SetHex(std::string(64, '5'));
            r.bits = 0x207fffff;
            return r;
        });
    }
};

} // namespace

TEST(StratumJobBuildUnchanged, WithoutTheJobHooksTheBuildIsUnchanged)
{
    const bool record = std::getenv("C2POOL_RECORD_JOB_BUILD") != nullptr;
    std::vector<std::pair<std::string, std::string>> got;

    for (const int64_t version : {35, 36}) {
        Rig r;
        r.mi.set_cached_share_version(version);
        r.mi.set_donation_script(script(version == 35 ? 0xd5 : 0xd6));
        r.mi.refresh_work();
        const std::string v = "v" + std::to_string(version);
        got.emplace_back(v + "/refresh_pplns_calls", std::to_string(r.pplns_calls));
        int n = 0;
        for (const char* prev : {"", "0b", "0c", "0c"}) {
            const uint256 p = *prev ? h(prev) : uint256();
            const auto cbr = r.mi.build_connection_coinbase(p, "aabbccdd", script(0x77), {});
            const std::string k = v + "/" + std::to_string(n++) + ":" + (*prev ? prev : "genesis");
            got.emplace_back(k + "/held", cbr.held ? "1" : "0");
            got.emplace_back(k + "/coinb1", cbr.coinb1);
            got.emplace_back(k + "/coinb2", cbr.coinb2);
            got.emplace_back(k + "/ref_inputs", r.ref_inputs);
            got.emplace_back(k + "/calls", std::to_string(r.pplns_calls) + "," + std::to_string(r.ref_calls));
        }
    }

    if (record) {
        for (const auto& [k, val] : got)
            std::cout << "    {\"" << k << "\", \"" << val << "\"},\n";
        GTEST_SKIP() << "recorded " << got.size() << " values";
    }
    ASSERT_FALSE(kRecorded.empty()) << "no recorded values";
    std::map<std::string, std::string> built;
    for (const auto& [k, val] : got)
        ASSERT_TRUE(built.emplace(k, val).second) << "key twice: " << k;
    EXPECT_EQ(built.size(), kRecorded.size());
    for (const auto& [k, val] : kRecorded) {
        const auto it = built.find(k);
        ASSERT_NE(it, built.end()) << k;
        EXPECT_EQ(it->second, val) << k;
    }
}
