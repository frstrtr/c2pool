// SPDX-License-Identifier: AGPL-3.0-or-later
// The helper's transaction mode (../mweb_check/mweb_tx_server.hpp): its
// messages, and the program itself, started as the node starts it. What the
// checks answer is tested in mweb_tx_kat_test.cpp; here the answers have to
// be the same ones.

#include "mweb_helper_process.hpp"
#include "mweb_tx_test_util.hpp"

#include "../mweb_check/mweb_tx_protocol.hpp"

#include <gtest/gtest.h>

#include <sys/resource.h>
#include <sys/time.h>

using namespace mweb_tx_test;
namespace mc = ltc::mweb_check;
namespace mt = ltc::mweb_check::tx;

namespace {

class Helper : public mweb_helper_test::HelperProcess
{
public:
    mc::Ready open(uint64_t cap = uint64_t{1} << 30)
    {
        spawn(mt::kTxProtocolVersion, {"--tx"}, cap);
        mc::Ready r;
        std::vector<uint8_t> b(mc::kReadySize);
        EXPECT_TRUE(receive(b) && mc::decode_ready(b.data(), r)) << "exit " << exit_status();
        return r;
    }
    bool answer(mt::Answer& a)
    {
        std::vector<uint8_t> b(mt::kAnswerFixedSize);
        mt::AnswerSizes n;
        if (!receive(b) || !mt::decode_answer_fixed(b.data(), a, n)) return false;
        std::vector<uint8_t> rest(n.rest);
        return receive(rest) && mt::decode_answer_rest(rest, n, a);
    }
    mt::Answer ask(mt::RequestHeader r, const Bytes& tx, const std::vector<mt::Coin>& coins = {})
    {
        const std::vector<uint8_t> coin_bytes = mt::encode_coins(coins);
        r.id = ++m_id;
        r.tx_length = static_cast<uint32_t>(tx.size());
        r.coins_length = static_cast<uint32_t>(coin_bytes.size());
        mt::Answer a;
        EXPECT_TRUE(send(mt::encode_request(r)) && send(tx) && send(coin_bytes));
        EXPECT_TRUE(answer(a)) << "exit " << exit_status();
        EXPECT_EQ(a.id, r.id);
        EXPECT_EQ(a.kind, r.kind);
        return a;
    }
    mt::Answer check(const Bytes& tx) { return ask({}, tx); }
    mt::Answer policy(const Spend& s, int64_t fee, bool taproot_active)
    {
        mt::RequestHeader r;
        r.kind = mt::Request::TxPolicy;
        r.fee = fee;
        r.taproot_active = taproot_active;
        std::vector<mt::Coin> coins;
        for (const native::TxCoin& c : s.coins) coins.push_back({c.value, c.script});
        return ask(r, s.bytes(), coins);
    }

private:
    uint64_t m_id = 0;
};

mt::RequestHeader request(mt::Request kind, uint32_t tx_length, uint32_t coins_length = 0)
{
    mt::RequestHeader r;
    r.kind = kind;
    r.tx_length = tx_length;
    r.coins_length = coins_length;
    return r;
}

void expect_same(const mt::Answer& a, const native::TxCheck& r)
{
    EXPECT_EQ(static_cast<int>(a.status), static_cast<int>(r.status));
    EXPECT_EQ(a.core_class, r.core_class);
    EXPECT_EQ(a.reason, r.reason);
    EXPECT_EQ(a.detail, r.detail);
    const mt::Facts& f = a.facts;
    EXPECT_EQ(f.txid, r.facts.txid);
    EXPECT_EQ(f.wtxid, r.facts.wtxid);
    EXPECT_EQ(f.mweb_only, r.facts.mweb_only);
    EXPECT_EQ(f.has_pegout, r.facts.has_pegout);
    EXPECT_EQ(f.weight, r.facts.weight);
    EXPECT_EQ(f.mweb_weight, r.facts.mweb_weight);
    EXPECT_EQ(f.has_mweb_fee, r.facts.has_mweb_fee);
    EXPECT_EQ(f.mweb_fee, r.facts.mweb_fee);
    EXPECT_EQ(f.pegout_sigops, r.facts.pegout_sigops);
    EXPECT_EQ(f.lock_height, r.facts.lock_height);
    EXPECT_EQ(f.kernel_ids, r.facts.kernel_ids);
    EXPECT_EQ(f.spent_ids, r.facts.spent_ids);
    ASSERT_EQ(f.outputs.size(), r.facts.outputs.size());
    for (size_t i = 0; i < f.outputs.size(); ++i) {
        EXPECT_EQ(f.outputs[i].id, r.facts.outputs[i].id);
        EXPECT_EQ(f.outputs[i].offset, r.facts.outputs[i].offset);
        EXPECT_EQ(f.outputs[i].length, r.facts.outputs[i].length);
    }
}
void expect_same(const mt::Answer& a, const native::TxPolicy& r)
{
    EXPECT_EQ(static_cast<int>(a.status), static_cast<int>(r.status));
    EXPECT_EQ(a.core_class, r.core_class);
    EXPECT_EQ(a.reason, r.reason);
    EXPECT_EQ(a.detail, r.detail);
    const mt::Policy& p = a.policy;
    EXPECT_EQ(p.sigop_cost, r.sigop_cost);
    EXPECT_EQ(p.vsize, r.vsize);
    EXPECT_EQ(p.min_fee, r.min_fee);
    EXPECT_EQ(p.fee_per_kb, r.fee_per_kb);
    EXPECT_EQ(p.scripts_ok, r.scripts_ok);
    EXPECT_EQ(p.script_class, r.script_class);
    EXPECT_EQ(p.script_reason, r.script_reason);
}

} // namespace

TEST(MwebTxProtocol, MessagesComeBackAsTheyWere)
{
    mt::RequestHeader r = request(mt::Request::TxPolicy, 1234, 5678);
    r.id = 0x1122334455667788;
    r.fee = 2'100'000'000'000'000;
    r.taproot_active = true;
    mt::RequestHeader back;
    const std::vector<uint8_t> bytes = mt::encode_request(r);
    ASSERT_EQ(bytes.size(), mt::kRequestSize);
    ASSERT_TRUE(mt::decode_request(bytes.data(), back));
    EXPECT_EQ(back.id, r.id);
    EXPECT_EQ(back.kind, r.kind);
    EXPECT_EQ(back.tx_length, r.tx_length);
    EXPECT_EQ(back.coins_length, r.coins_length);
    EXPECT_EQ(back.fee, r.fee);
    EXPECT_TRUE(back.taproot_active);

    const std::vector<mt::Coin> coins = {{5, {1, 2, 3}}, {-7, {}}};
    std::vector<mt::Coin> coins_back;
    ASSERT_TRUE(mt::decode_coins(mt::encode_coins(coins), coins_back));
    ASSERT_EQ(coins_back.size(), 2u);
    for (size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(coins_back[i].value, coins[i].value);
        EXPECT_EQ(coins_back[i].script, coins[i].script);
    }

    mt::Answer a;
    a.id = 9;
    a.status = mt::Status::Refused;
    a.core_class = 4;
    a.cpu_us = 77;
    a.vm_hwm_kb = 88;
    a.reason = "reason";
    a.detail = std::string(70'000, 'x');   // cut to what a message may hold
    const std::vector<uint8_t> refusal = mt::encode_answer(a);
    mt::Answer got;
    mt::AnswerSizes n;
    ASSERT_TRUE(mt::decode_answer_fixed(refusal.data(), got, n));
    ASSERT_TRUE(mt::decode_answer_rest({refusal.begin() + mt::kAnswerFixedSize, refusal.end()}, n, got));
    EXPECT_EQ(got.id, 9u);
    EXPECT_EQ(got.status, mt::Status::Refused);
    EXPECT_EQ(got.core_class, 4);
    EXPECT_EQ(got.cpu_us, 77u);
    EXPECT_EQ(got.vm_hwm_kb, 88u);
    EXPECT_EQ(got.reason, "reason");
    EXPECT_EQ(got.detail, mc::cut_message(a.detail));
}

TEST(MwebTxProtocol, ValuesOutOfRangeAreRefused)
{
    mt::RequestHeader back;
    const auto refused = [&back](const mt::RequestHeader& r) {
        const std::vector<uint8_t> b = mt::encode_request(r);
        return !mt::decode_request(b.data(), back);
    };
    EXPECT_FALSE(refused(request(mt::Request::Tx, 10)));
    EXPECT_FALSE(refused(request(mt::Request::TxPolicy, 10, 0)));
    EXPECT_TRUE(refused(request(static_cast<mt::Request>(0), 10)));
    EXPECT_TRUE(refused(request(static_cast<mt::Request>(3), 10)));
    EXPECT_TRUE(refused(request(mt::Request::Tx, 10, 1)));
    mt::RequestHeader r = request(mt::Request::Tx, 10);
    r.fee = 1;
    EXPECT_TRUE(refused(r));
    r.fee = 0;
    r.taproot_active = true;
    EXPECT_TRUE(refused(r));
    std::vector<uint8_t> magic = mt::encode_request(request(mt::Request::Tx, 10));
    magic[0] ^= 1;
    EXPECT_FALSE(mt::decode_request(magic.data(), back));

    std::vector<mt::Coin> coins;
    const std::vector<uint8_t> one = mt::encode_coins({{5, {1, 2, 3}}});
    EXPECT_TRUE(mt::decode_coins(one, coins));
    EXPECT_TRUE(mt::decode_coins({}, coins));
    EXPECT_TRUE(coins.empty());
    EXPECT_FALSE(mt::decode_coins({one.begin(), one.end() - 1}, coins));
    EXPECT_FALSE(mt::decode_coins({one.begin(), one.begin() + 5}, coins));
    EXPECT_TRUE(mt::decode_coins(mt::encode_coins(std::vector<mt::Coin>(mt::kMaxCoins)), coins));
    EXPECT_FALSE(mt::decode_coins(mt::encode_coins(std::vector<mt::Coin>(mt::kMaxCoins + 1)), coins));

    // An answer whose parts do not add up to its length.
    mt::Answer a;
    a.status = mt::Status::Ok;
    a.facts.kernel_ids.resize(2);
    a.facts.outputs.resize(1);
    const std::vector<uint8_t> good = mt::encode_answer(a);
    mt::AnswerSizes n;
    mt::Answer got;
    ASSERT_TRUE(mt::decode_answer_fixed(good.data(), got, n));
    std::vector<uint8_t> rest(good.begin() + mt::kAnswerFixedSize, good.end());
    ASSERT_TRUE(mt::decode_answer_rest(rest, n, got));
    EXPECT_EQ(got.facts.kernel_ids.size(), 2u);
    EXPECT_EQ(got.facts.outputs.size(), 1u);
    rest[mt::kFactsFixedSize - 12] = 3;   // the kernels' count
    EXPECT_FALSE(mt::decode_answer_rest(rest, n, got));
    rest.resize(mt::kFactsFixedSize - 1);
    n.rest = static_cast<uint32_t>(rest.size());
    EXPECT_FALSE(mt::decode_answer_rest(rest, n, got));
    std::vector<uint8_t> status = good;
    status[13] = 3;
    EXPECT_FALSE(mt::decode_answer_fixed(status.data(), got, n));
    std::vector<uint8_t> long_rest = good;
    long_rest[mt::kAnswerFixedSize - 1] = 1;   // 2^24 bytes
    EXPECT_FALSE(mt::decode_answer_fixed(long_rest.data(), got, n));
}

TEST(MwebTxServer, AnswersAsTheChecksDo)
{
    Helper h;
    const mc::Ready ready = h.open();
    EXPECT_EQ(ready.version, mt::kTxProtocolVersion);
    EXPECT_EQ(ready.nice, 19);

    const std::vector<CMutableTransaction> txs = {
        plain(), with_pegins(pegin()), mweb_only(one_kernel(0, {PegOutCoin(50'000, Key(9).p2pkh())}, {}, 77)),
        mweb_only(unbalanced(one_kernel(0))), with_pegins(unbalanced(pegin()))};
    for (const CMutableTransaction& tx : txs) {
        const Bytes b = network_bytes(tx);
        expect_same(h.check(b), native::check_relay_tx(b.data(), b.size()));
    }
    expect_same(h.check({}), native::check_relay_tx(nullptr, 0));

    std::vector<Spend> spends = {signed_spend({Kind::P2pkh, Kind::P2tr}),
                                 signed_spend({Kind::P2wpkh}, [](unsigned int, const uint256&) { return Hash(Bytes{1}); }),
                                 signed_spend({Kind::P2tr})};
    for (const Spend& s : spends) {
        for (const bool taproot_active : {true, false}) {
            const Bytes b = s.bytes();
            expect_same(h.policy(s, 4'000, taproot_active),
                        native::check_tx_policy(b.data(), b.size(), s.coins, 4'000, taproot_active));
        }
    }
    Spend no_coin = spends[0];
    no_coin.coins.pop_back();
    const mt::Answer fault = h.policy(no_coin, 4'000, true);
    EXPECT_EQ(fault.status, mt::Status::Fault);
    EXPECT_FALSE(fault.detail.empty());
    // It still answers.
    EXPECT_EQ(h.check(network_bytes(plain())).status, mt::Status::Ok);
    EXPECT_EQ(h.close_and_wait(), 0);
}

// The CPU time of the request alone, not of the process so far.
TEST(MwebTxServer, MeasuresTheRequestsCpuTime)
{
    Helper h;
    h.open();
    const Bytes light = network_bytes(plain());
    test::TxBuilder b;
    for (int i = 0; i < 60; ++i) b.AddOutput(1'000);
    const Bytes heavy = network_bytes(mweb_only(b.AddInput(70'000).AddPlainKernel(10'000).Build().GetTransaction()));
    h.check(light);
    const mt::Answer work = h.check(heavy), after = h.check(light);
    ASSERT_EQ(work.status, mt::Status::Ok) << work.reason;
    EXPECT_GT(work.cpu_us, 1'000u);
    EXPECT_LT(after.cpu_us * 2, work.cpu_us);
    EXPECT_GT(work.vm_hwm_kb, 1'000u);
}

TEST(MwebTxServer, MessagesItDoesNotKnowEndIt)
{
    const auto exit_after = [](const std::vector<uint8_t>& bytes) {
        Helper h;
        h.open();
        h.send(bytes);
        return h.exit_status();
    };
    std::vector<uint8_t> magic = mt::encode_request(request(mt::Request::Tx, 1));
    magic[0] ^= 1;
    EXPECT_EQ(exit_after(magic), mc::kExitUsage);
    EXPECT_EQ(exit_after(mt::encode_request(request(static_cast<mt::Request>(3), 1))), mc::kExitUsage);
    // Refused by its length, before a byte of it is read.
    EXPECT_EQ(exit_after(mt::encode_request(request(mt::Request::Tx, mt::kMaxTxBytes + 1))), mc::kExitOversize);
    EXPECT_EQ(exit_after(mt::encode_request(request(mt::Request::TxPolicy, 0, mt::kMaxCoinBytes + 1))), mc::kExitOversize);
    std::vector<uint8_t> coins = mt::encode_request(request(mt::Request::TxPolicy, 0, 5));
    coins.insert(coins.end(), 5, 0);
    EXPECT_EQ(exit_after(coins), mc::kExitUsage);
}

TEST(MwebTxServer, ItEndsWithTheSocketEvenInTheMiddleOfARequest)
{
    Helper idle;
    idle.open();
    EXPECT_EQ(idle.close_and_wait(), 0);
    Helper cut;
    cut.open();
    ASSERT_TRUE(cut.send(mt::encode_request(request(mt::Request::Tx, 1000))));
    ASSERT_TRUE(cut.send(std::vector<uint8_t>(10, 1)));
    EXPECT_EQ(cut.close_and_wait(), 0);
}

// The largest messages are read and answered.
TEST(MwebTxServer, TheLargestMessagesAreAnswered)
{
    Helper h;
    h.open();
    const mt::Answer tx = h.check(Bytes(mt::kMaxTxBytes, 1));
    EXPECT_EQ(tx.status, mt::Status::Refused);
    EXPECT_EQ(tx.reason, native::kTxMalformed);
    mt::RequestHeader r;
    r.kind = mt::Request::TxPolicy;
    const std::vector<mt::Coin> coins(mt::kMaxCoins, {1, std::vector<uint8_t>(10'000, OP_1)});
    ASSERT_EQ(mt::encode_coins(coins).size(), mt::kMaxCoinBytes);
    EXPECT_EQ(h.ask(r, network_bytes(plain()), coins).status, mt::Status::Fault);   // one input
    EXPECT_EQ(h.close_and_wait(), 0);
}

// A CPU limit set from outside ends it in the middle of a check.
TEST(MwebTxServer, ItEndsAtTheNodesCpuLimit)
{
    Helper h;
    h.open();
    struct rlimit limit = {1, 2};
    ASSERT_EQ(::prlimit(h.pid(), RLIMIT_CPU, &limit, nullptr), 0);
    const Bytes tx = network_bytes(plain());
    mt::RequestHeader r = request(mt::Request::Tx, static_cast<uint32_t>(tx.size()));
    std::vector<uint8_t> one = mt::encode_request(r);
    one.insert(one.end(), tx.begin(), tx.end());
    mt::Answer a;
    while (h.send(one) && h.answer(a)) {}
    EXPECT_EQ(h.exit_status(), 1000 + SIGXCPU);
}
