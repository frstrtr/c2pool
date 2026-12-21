// SPDX-License-Identifier: AGPL-3.0-or-later
// The Litecoin side of pool_ref.hpp. libmw's test framework makes the MWEB
// transactions (test_framework/TxBuilder.h), Litecoin Core's CTxMemPool
// (txmempool.cpp, unmodified) is the pool. What txmempool.cpp calls outside
// itself is defined at the end, as litecoind's pool sees it with no fee
// estimator and no listeners.
//
// Litecoin's header space: no c2pool header is included here.

#include "pool_ref.hpp"

#include <amount.h>
#include <coins.h>
#include <logging.h>
#include <mweb/mweb_models.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/standard.h>
#include <streams.h>
#include <sync.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>
#include <version.h>

#include <mw/consensus/Aggregation.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/Header.h>
#include <test_framework/TxBuilder.h>
#include <test_framework/models/Tx.h>

#include <boost/optional.hpp>

#include <algorithm>
#include <cstdlib>
#include <exception>
#include <map>
#include <memory>
#include <stdexcept>
#include <utility>

namespace ltc {
namespace mweb {
namespace pool_ref {

struct Reference {
    CTxMemPool pool;
    std::vector<CTransactionRef> txs;                // by handle
    std::map<mw::Hash, test::TxOutput> outputs;      // every MWEB output made here, with its keys
    std::vector<CBlock> blocks;                      // by handle
};

namespace {

Id to_id(const uint256& h)
{
    Id out{};
    std::copy(h.begin(), h.end(), out.begin());
    return out;
}

Id to_id(const mw::Hash& h)
{
    Id out{};
    const auto& v = h.vec();
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

uint256 to_uint256(const Id& id)
{
    uint256 out;
    std::copy(id.begin(), id.end(), out.begin());
    return out;
}

mw::Hash to_hash(const Id& id) { return mw::Hash(std::vector<uint8_t>(id.begin(), id.end())); }

std::vector<uint8_t> bytes_of(const CTransaction& tx)
{
    std::vector<uint8_t> out;
    CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, out, 0, tx);
    return out;
}

// The created outputs' places, as mweb_native/mweb_tx.cpp finds them: the
// MWEB part ends where the lock time, the last four bytes, starts.
std::vector<Place> places(const mw::Transaction& part, const std::vector<uint8_t>& bytes)
{
    size_t at = bytes.size() - sizeof(uint32_t) - ::GetSerializeSize(part, PROTOCOL_VERSION)
        + ::GetSerializeSize(part.GetKernelOffset(), PROTOCOL_VERSION)
        + ::GetSerializeSize(part.GetStealthOffset(), PROTOCOL_VERSION)
        + ::GetSerializeSize(part.GetInputs(), PROTOCOL_VERSION) + ::GetSizeOfCompactSize(part.GetOutputs().size());
    std::vector<Place> out;
    for (const Output& output : part.GetOutputs()) {
        std::vector<uint8_t> b;
        CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, b, 0, output);
        if (at > bytes.size() || b.size() > bytes.size() - at || !std::equal(b.begin(), b.end(), bytes.begin() + at))
            throw std::logic_error("an output is not at its place");
        Place p;
        p.id = to_id(output.GetOutputID());
        p.offset = static_cast<uint32_t>(at);
        p.length = static_cast<uint32_t>(b.size());
        out.push_back(p);
        at += b.size();
    }
    return out;
}

void keep_outputs(Reference& r, const test::Tx& made)
{
    for (const test::TxOutput& o : made.GetOutputs())
        r.outputs.emplace(o.GetOutputID(), o);
}

// Takes the tx and says what Core computes from it.
Tx describe(Reference& r, CTransactionRef tx, int64_t fee)
{
    Tx t;
    t.handle = static_cast<uint32_t>(r.txs.size());
    t.bytes = bytes_of(*tx);
    t.txid = to_id(tx->GetHash());
    t.mweb_only = tx->IsMWEBOnly();
    t.has_pegout = tx->mweb_tx.HasPegOut();
    t.mweb_weight = tx->mweb_tx.GetMWEBWeight();
    const boost::optional<CAmount> mweb_fee = tx->mweb_tx.GetFee();
    t.mweb_fee = mweb_fee ? *mweb_fee : 0;
    t.lock_height = tx->mweb_tx.GetLockHeight();
    for (const PegOutCoin& pegout : tx->mweb_tx.GetPegOuts())
        t.pegout_sigops += pegout.GetScriptPubKey().GetSigOpCount(false);
    t.fee = fee;
    t.vsize = GetVirtualTransactionSize(*tx, 0, 0);
    t.fee_per_kb = CFeeRate(fee, static_cast<size_t>(t.vsize), t.mweb_weight).GetFeePerK();
    if (tx->HasMWEBTx()) {
        const mw::Transaction& part = *tx->mweb_tx.m_transaction;
        for (const Kernel& kernel : part.GetKernels()) t.kernel_ids.push_back(to_id(kernel.GetKernelID()));
        for (const Input& input : part.GetInputs()) t.spent_ids.push_back(to_id(input.GetOutputID()));
        t.outputs = places(part, t.bytes);
    }
    r.txs.push_back(std::move(tx));
    return t;
}

CTransactionRef mweb_only(const mw::Transaction::CPtr& part)
{
    CMutableTransaction m;
    m.mweb_tx = MWEB::Tx(part);
    return MakeTransactionRef(std::move(m));
}

template <typename F>
Tx guarded(Reference* r, F&& make) noexcept
{
    Tx t;
    if (!r) {
        t.error = "no reference";
        return t;
    }
    try {
        return make(*r);
    } catch (const std::exception& e) {
        t.error = e.what();
    } catch (...) {
        t.error = "unknown exception";
    }
    return t;
}

} // namespace

Reference* open_reference()
{
    try {
        return new Reference();
    } catch (...) {
        return nullptr;
    }
}

void close_reference(Reference* r) { delete r; }

Tx pegin(Reference* r, const Id& coin_txid, uint32_t coin_index, int64_t coin_value, int64_t amount, int64_t fee,
         const std::vector<uint8_t>& change_script)
{
    return guarded(r, [&](Reference& ref) {
        if (amount <= 0 || fee < 0 || coin_value - amount - fee <= 0)
            throw std::invalid_argument("the coin does not pay for the peg-in");
        // The builder does not count a peg-in kernel's fee: the MWEB part pays none.
        const test::Tx part = test::TxBuilder().AddPeginKernel(amount).AddOutput(amount).Build();
        keep_outputs(ref, part);
        CMutableTransaction m;
        m.vin.emplace_back(COutPoint(to_uint256(coin_txid), coin_index));
        m.vout.emplace_back(amount, GetScriptForPegin(part.GetKernels().front().GetKernelID()));
        m.vout.emplace_back(coin_value - amount - fee, CScript(change_script.begin(), change_script.end()));
        m.mweb_tx = MWEB::Tx(part.GetTransaction());
        return describe(ref, MakeTransactionRef(std::move(m)), fee);
    });
}

Tx spend(Reference* r, const std::vector<Id>& inputs, uint32_t outputs, int64_t fee, int32_t lock_height)
{
    return guarded(r, [&](Reference& ref) {
        if (inputs.empty() || outputs == 0 || fee < 0) throw std::invalid_argument("nothing to spend");
        test::TxBuilder b;
        int64_t total = 0;
        for (const Id& id : inputs) {
            const auto it = ref.outputs.find(to_hash(id));
            if (it == ref.outputs.end()) throw std::invalid_argument("an output the reference did not make");
            b.AddInput(it->second);
            total += static_cast<int64_t>(it->second.GetAmount());
        }
        int64_t left = total - fee;
        if (left < static_cast<int64_t>(outputs)) throw std::invalid_argument("the inputs do not pay the fee");
        for (uint32_t i = 0; i < outputs; ++i) {
            const int64_t v = i + 1 == outputs ? left : left / static_cast<int64_t>(outputs - i);
            b.AddOutput(v);
            left -= v;
        }
        b.AddPlainKernel(fee, true, lock_height > 0 ? boost::optional<int32_t>(lock_height) : boost::optional<int32_t>());
        const test::Tx part = b.Build();
        keep_outputs(ref, part);
        return describe(ref, mweb_only(part.GetTransaction()), fee);
    });
}

Tx pegout(Reference* r, const Id& input, int64_t fee)
{
    return guarded(r, [&](Reference& ref) {
        const auto it = ref.outputs.find(to_hash(input));
        if (it == ref.outputs.end()) throw std::invalid_argument("an output the reference did not make");
        const test::TxOutput spent = it->second;
        const int64_t amount = static_cast<int64_t>(spent.GetAmount());
        const int64_t kept = (amount - fee) / 2;
        if (fee < 0 || kept <= 0 || amount - fee - kept <= 0) throw std::invalid_argument("too little to peg out");
        const test::Tx part =
            test::TxBuilder().AddInput(spent).AddPegoutKernel(amount - fee - kept, fee, true).AddOutput(kept).Build();
        keep_outputs(ref, part);
        return describe(ref, mweb_only(part.GetTransaction()), fee);
    });
}

Tx aggregate(Reference* r, uint32_t a, uint32_t b)
{
    return guarded(r, [&](Reference& ref) {
        if (a >= ref.txs.size() || b >= ref.txs.size() || a == b) throw std::invalid_argument("no such txs");
        const CTransactionRef& ta = ref.txs[a];
        const CTransactionRef& tb = ref.txs[b];
        if (!ta->IsMWEBOnly() || !tb->IsMWEBOnly()) throw std::invalid_argument("not MWEB-only");
        const mw::Transaction::CPtr both =
            Aggregation::Aggregate({ta->mweb_tx.m_transaction, tb->mweb_tx.m_transaction});
        const boost::optional<CAmount> fee = both->GetTotalFee();
        return describe(ref, mweb_only(both), fee ? *fee : 0);
    });
}

Tx read_tx(Reference* r, const std::vector<uint8_t>& bytes)
{
    return guarded(r, [&](Reference& ref) {
        CDataStream s(bytes, SER_NETWORK, PROTOCOL_VERSION);
        CMutableTransaction m;
        s >> m;
        if (!s.empty()) throw std::invalid_argument("bytes after the tx");
        return describe(ref, MakeTransactionRef(std::move(m)), 0);
    });
}

bool add(Reference* r, uint32_t tx, int64_t fee)
{
    if (!r || tx >= r->txs.size()) return false;
    try {
        LOCK(r->pool.cs);
        r->pool.addUnchecked(CTxMemPoolEntry(r->txs[tx], fee, /*time=*/1000, /*entry_height=*/100,
                                             /*spends_coinbase=*/false, /*sigops_cost=*/0, LockPoints()));
        return true;
    } catch (...) {
        return false;
    }
}

std::vector<Id> pool_txids(Reference* r)
{
    std::vector<Id> out;
    if (!r) return out;
    std::vector<uint256> hashes;
    r->pool.queryHashes(hashes);
    for (const uint256& h : hashes) out.push_back(to_id(h));
    std::sort(out.begin(), out.end());
    return out;
}

Block block_of(Reference* r, const std::vector<uint32_t>& txs, int32_t height)
{
    Block out;
    if (!r) {
        out.error = "no reference";
        return out;
    }
    try {
        CBlock block;
        std::vector<mw::Transaction::CPtr> parts;
        for (uint32_t h : txs) {
            if (h >= r->txs.size()) throw std::invalid_argument("no such tx");
            const CTransactionRef& tx = r->txs[h];
            if (tx->HasMWEBTx()) parts.push_back(tx->mweb_tx.m_transaction);
            if (tx->IsMWEBOnly()) continue;
            CMutableTransaction m(*tx);
            m.mweb_tx = MWEB::Tx();   // a block carries the MWEB parts in its own
            block.vtx.push_back(MakeTransactionRef(std::move(m)));
        }
        const mw::Transaction::CPtr all = Aggregation::Aggregate(parts);
        const auto header = std::make_shared<mw::Header>(height, mw::Hash(), mw::Hash(), mw::Hash(),
                                                         BlindingFactor(), BlindingFactor(), 0, 0);
        block.mweb_block = MWEB::Block(std::make_shared<mw::Block>(header, all->GetBody()));
        for (const Kernel& kernel : all->GetKernels()) out.kernel_ids.push_back(to_id(kernel.GetKernelID()));
        for (const Input& input : all->GetInputs()) out.spent_ids.push_back(to_id(input.GetOutputID()));
        for (const Output& output : all->GetOutputs()) out.created_ids.push_back(to_id(output.GetOutputID()));
        out.handle = static_cast<uint32_t>(r->blocks.size());
        r->blocks.push_back(std::move(block));
    } catch (const std::exception& e) {
        out.error = e.what();
    } catch (...) {
        out.error = "unknown exception";
    }
    return out;
}

bool remove_for_block(Reference* r, uint32_t block, uint32_t height)
{
    if (!r || block >= r->blocks.size()) return false;
    try {
        LOCK(r->pool.cs);
        r->pool.removeForBlock(r->blocks[block], height, nullptr);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace pool_ref
} // namespace mweb
} // namespace ltc

// ── what txmempool.cpp calls outside itself ─────────────────────────────
// No fee estimator is passed to the pool, so these three are never called.
void CBlockPolicyEstimator::processBlock(unsigned int, std::vector<const CTxMemPoolEntry*>&) {}
void CBlockPolicyEstimator::processTransaction(const CTxMemPoolEntry&, bool) {}
bool CBlockPolicyEstimator::removeTx(uint256, bool) { return true; }
// No listeners.
struct MainSignalsInstance {};
void CMainSignals::TransactionRemovedFromMempool(const CTransactionRef&, MemPoolRemovalReason, uint64_t) {}
CMainSignals& GetMainSignals()
{
    static CMainSignals signals;
    return signals;
}
bool BCLog::Logger::WillLogCategory(BCLog::LogFlags) const { return false; }
int64_t GetTime() { return 1000; }
CFeeRate incrementalRelayFee(DEFAULT_INCREMENTAL_RELAY_FEE);
unsigned int nBytesPerSigOp = DEFAULT_BYTES_PER_SIGOP;
// Only removeForReorg and check() reach these; the tests call neither.
bool CheckFinalTx(const CTransaction&, int) { std::abort(); }
bool CheckSequenceLocks(const CTxMemPool&, const CTransaction&, int, LockPoints*, bool) { std::abort(); }
bool TestLockPointValidity(const LockPoints*) { std::abort(); }
int GetSpendHeight(const CCoinsViewCache&) { std::abort(); }
void UpdateCoins(const CTransaction&, CCoinsViewCache&, int) { std::abort(); }
