// SPDX-License-Identifier: AGPL-3.0-or-later
// Chains of whole blocks with extension blocks, for the tests of the MWEB
// state (../mweb_native/mweb_state.hpp). The transactions come from libmw's
// own test framework. What each block leaves unspent is counted here, from
// the blocks' inputs and outputs alone, so a test compares the state with
// something libmw did not compute.
//
// Litecoin's header space: include no c2pool header beside this one except
// the state's.
#pragma once

#include "../mweb_native/mweb_state.hpp"

#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <version.h>

#include <mw/interfaces/db_interface.h>
#include <mw/node/CoinsView.h>

#include <test_framework/TxBuilder.h>
#include <test_framework/models/Tx.h>

#include <boost/optional.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace mweb_state_test {

namespace native = ltc::mweb::native;
using native::Id;

template <typename Bytes>
Id to_id(const Bytes& in)
{
    Id out{};
    std::copy(in.begin(), in.end(), out.begin());
    return out;
}
inline Id to_id(const mw::Hash& h) { return to_id(h.vec()); }

inline std::vector<uint8_t> network_bytes(const CBlock& block)
{
    std::vector<uint8_t> out;
    CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, out, 0, block);
    return out;
}

inline CScript witness_script(opcodetype version, const std::vector<uint8_t>& program)
{
    CScript s;
    s << version << program;
    return s;
}

// The generator's view never reaches a database.
class NoDb final : public mw::DBWrapper
{
public:
    bool Read(const std::string&, std::vector<uint8_t>&) const final { return false; }
    std::unique_ptr<mw::DBIterator> NewIterator() final { throw std::logic_error("no database"); }
    std::unique_ptr<mw::DBBatch> CreateBatch() final { throw std::logic_error("no database"); }
};

// A block and what the chain looks like after it.
struct Made {
    CBlock block;
    std::vector<uint8_t> bytes;
    int32_t height = -1;
    std::set<Id> unspent;
    std::vector<test::TxOutput> coins;   // the unspent ones this generator can spend

    Id hash() const { return to_id(block.GetHash()); }
    Id prev() const { return to_id(block.hashPrevBlock); }
    bool has_mweb() const { return !block.mweb_block.IsNull(); }
    Id hogex_txid() const { return has_mweb() ? to_id(block.vtx.back()->GetHash()) : Id{}; }
    int64_t amount() const { return has_mweb() ? block.vtx.back()->vout.front().nValue : 0; }
};

class Chain
{
public:
    // `dir` takes the generator's own (empty) libmw files.
    Chain(int32_t pin, std::string dir) : m_pin(pin), m_dir(std::move(dir))
    {
        Made before;
        before.height = pin - 1;
        before.block.vtx.push_back(coinbase(before.height));
        before.block.nVersion = 0x20000000;
        before.block.nTime = static_cast<uint32_t>(before.height);
        before.bytes = network_bytes(before.block);
        m_blocks.push_back(std::move(before));
        reset_view();
    }

    // The same blocks up to `height`, to go another way from there.
    Chain fork(int32_t height, std::string dir) const
    {
        Chain c(m_pin, std::move(dir));
        c.m_salt = m_salt + 1000;
        c.m_blocks.assign(m_blocks.begin(), m_blocks.begin() + (height - m_pin + 2));
        for (const Made& m : c.m_blocks)
            if (m.has_mweb()) c.m_view->ApplyBlock(m.block.mweb_block.m_block, false);
        return c;
    }

    int32_t pin() const { return m_pin; }
    int32_t tip_height() const { return m_blocks.back().height; }
    const Made& tip() const { return m_blocks.back(); }
    const Made& at(int32_t height) const { return m_blocks.at(static_cast<size_t>(height - m_pin + 1)); }

    // Every output any block of this chain created.
    std::set<Id> all_outputs() const
    {
        std::set<Id> all;
        for (const Made& m : m_blocks)
            if (m.has_mweb())
                for (const Output& o : m.block.mweb_block.m_block->GetOutputs()) all.insert(to_id(o.GetOutputID()));
        return all;
    }

    // The extension block on the tip with these transactions.
    mw::Block::CPtr build_mweb(const std::vector<mw::Transaction::CPtr>& txs) const
    {
        mw::CoinsViewCache tmp(m_view);
        return tmp.BuildNextBlock(static_cast<uint64_t>(tip_height() + 1), txs);
    }

    // A whole block around it: coinbase, one peg-in tx per peg-in kernel,
    // HogEx.
    CBlock assemble(const mw::Block::CPtr& mweb) const
    {
        const int32_t h = tip_height() + 1;
        CBlock b;
        b.nVersion = 0x20000000;
        b.nTime = static_cast<uint32_t>(h);
        b.nNonce = m_salt;
        b.hashPrevBlock = tip().block.GetHash();
        b.vtx.push_back(coinbase(h));
        CMutableTransaction hogex;
        hogex.m_hogEx = true;
        if (tip().has_mweb()) hogex.vin.push_back(CTxIn(COutPoint(tip().block.vtx.back()->GetHash(), 0)));
        for (const PegInCoin& coin : mweb->GetPegIns()) {
            CMutableTransaction t;
            t.vin.resize(1);
            t.vin[0].prevout.n = static_cast<uint32_t>(h);
            t.vout.push_back(CTxOut(coin.GetAmount(), witness_script(OP_9, coin.GetKernelID().vec())));
            b.vtx.push_back(MakeTransactionRef(std::move(t)));
            hogex.vin.push_back(CTxIn(COutPoint(b.vtx.back()->GetHash(), 0)));
        }
        hogex.vout.push_back(CTxOut(tip().amount() + *mweb->GetSupplyChange(),
                                    witness_script(OP_8, mweb->GetHeader()->GetHash().vec())));
        for (const PegOutCoin& coin : mweb->GetPegOuts())
            hogex.vout.push_back(CTxOut(coin.GetAmount(), coin.GetScriptPubKey()));
        b.vtx.push_back(MakeTransactionRef(std::move(hogex)));
        b.mweb_block = MWEB::Block(mweb);
        return b;
    }

    // A block that is not added.
    Made made(const CBlock& block) const
    {
        Made m;
        m.block = block;
        m.bytes = network_bytes(block);
        m.height = tip_height() + 1;
        m.unspent = tip().unspent;
        m.coins = tip().coins;
        for (const Output& o : block.mweb_block.m_block->GetOutputs()) m.unspent.insert(to_id(o.GetOutputID()));
        for (const Input& i : block.mweb_block.m_block->GetInputs()) m.unspent.erase(to_id(i.GetOutputID()));
        return m;
    }

    const Made& add(const std::vector<test::Tx>& txs) { return add(assemble(build_mweb(transactions(txs))), txs, false); }

    const Made& add(const CBlock& block, const std::vector<test::Tx>& txs, bool any_metadata)
    {
        Made m = made(block);
        m_view->ApplyBlock(block.mweb_block.m_block, any_metadata);
        for (const test::Tx& tx : txs)
            for (const test::TxOutput& o : tx.GetOutputs()) m.coins.push_back(o);
        m.coins.erase(std::remove_if(m.coins.begin(), m.coins.end(),
                                     [&m](const test::TxOutput& o) { return m.unspent.count(to_id(o.GetOutputID())) == 0; }),
                      m.coins.end());
        m_blocks.push_back(std::move(m));
        return m_blocks.back();
    }

    // `n` more blocks with peg-ins, peg-outs, MWEB-to-MWEB spends, a spend
    // of a coin made in the same block, and empty extension blocks.
    void grow(int n)
    {
        for (int i = 0; i < n; ++i) {
            const int k = m_made++;
            std::vector<test::Tx> txs;
            if (k % 7 != 6) {
                std::vector<test::TxOutput> coins = tip().coins;
                for (int j = 0; j < 1 + k % 3; ++j) txs.push_back(test::Tx::CreatePegIn(100000 + k * 10 + j));
                if (k % 5 == 4) txs.push_back(split(txs.back().GetOutputs()[0], 50000));   // made and spent at once
                const auto big = std::find_if(coins.begin(), coins.end(),
                                              [](const test::TxOutput& o) { return o.GetAmount() > 5000; });
                if (k % 2 == 1 && big != coins.end()) {
                    txs.push_back(split(*big, 1000));
                    coins.erase(big);
                }
                if (k % 3 == 2 && !coins.empty() && coins.back().GetAmount() > 5)
                    txs.push_back(test::Tx::CreatePegOut(coins.back(), 5));
            }
            add(txs);
        }
    }

    // One coin into two, fee 7.
    static test::Tx split(const test::TxOutput& in, CAmount first)
    {
        return test::TxBuilder()
            .AddInput(in)
            .AddOutput(first)
            .AddOutput(static_cast<CAmount>(in.GetAmount()) - first - 7)
            .AddPlainKernel(7, true)
            .Build();
    }

    static std::vector<mw::Transaction::CPtr> transactions(const std::vector<test::Tx>& txs)
    {
        std::vector<mw::Transaction::CPtr> out;
        for (const test::Tx& tx : txs) out.push_back(tx.GetTransaction());
        return out;
    }

    static CTransactionRef coinbase(int32_t height)
    {
        CMutableTransaction t;
        t.vin.resize(1);
        t.vin[0].scriptSig = CScript() << height << OP_0;
        t.vout.push_back(CTxOut(1250000000, CScript() << OP_TRUE));
        return MakeTransactionRef(std::move(t));
    }

private:
    void reset_view()
    {
        FilePath(m_dir).CreateDir();
        m_view = std::make_shared<mw::CoinsViewCache>(
            mw::CoinsViewDB::Open(FilePath(m_dir), nullptr, std::make_shared<NoDb>()));
    }

    int32_t m_pin;
    std::string m_dir;
    uint32_t m_salt = 1;
    int m_made = 0;
    std::vector<Made> m_blocks;   // [0] is the block before the first with an extension block
    mw::CoinsViewCache::Ptr m_view;
};

} // namespace mweb_state_test
