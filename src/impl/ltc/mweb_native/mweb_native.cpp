// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_native.hpp"

#include <mw/consensus/KernelSumValidator.h>
#include <mw/exceptions/CryptoException.h>
#include <mw/exceptions/DeserializationException.h>
#include <mw/exceptions/ValidationException.h>
#include <mw/models/block/Block.h>
#include <mw/models/tx/Kernel.h>
#include <mw/models/tx/PegInCoin.h>
#include <mw/models/tx/PegOutCoin.h>
#include <mw/models/tx/Transaction.h>
#include <mw/node/BlockValidator.h>
#include <script/script.h>
#include <streams.h>
#include <version.h>

#include <algorithm>
#include <exception>
#include <ios>
#include <memory>
#include <set>
#include <unordered_map>
#include <vector>

namespace ltc {
namespace mweb {
namespace native {
namespace {

struct TrailingBytes : std::exception {
    const char* what() const noexcept override { return "bytes after the object"; }
};

template <typename T>
std::shared_ptr<const T> parse(const uint8_t* data, size_t size)
{
    std::vector<unsigned char> buf(data, data + size);
    VectorReader reader(SER_NETWORK, PROTOCOL_VERSION, buf, 0);
    auto obj = std::make_shared<T>();
    reader >> *obj;
    if (!reader.empty()) throw TrailingBytes{};
    return obj;
}

// libmw computes kernel sums and ids only for blocks that passed
// Block::Validate (node/BlockValidator.cpp:14, then
// node/CoinsViewCache.cpp:56), and its asserts are on in this object, so
// those entries validate first too.
std::shared_ptr<const mw::Block> valid_block(const uint8_t* data, size_t size)
{
    auto block = parse<mw::Block>(data, size);
    block->Validate();
    return block;
}

Result ok() { return Result{Verdict::Ok, 0, {}}; }

template <typename F>
Result guarded(F&& f) noexcept
{
    try {
        return f();
    } catch (const ValidationException& e) {
        return Result{Verdict::Bad, kRuleError, e.what()};
    } catch (const CryptoException& e) {
        return Result{Verdict::Bad, kCryptoError, e.what()};
    } catch (const DeserializationException& e) {
        return Result{Verdict::Bad, kParseError, e.what()};
    } catch (const std::ios_base::failure& e) {
        return Result{Verdict::Bad, kParseError, e.what()};
    } catch (const TrailingBytes& e) {
        return Result{Verdict::Bad, kParseError, e.what()};
    } catch (const std::exception& e) {
        return Result{Verdict::Fault, 0, e.what()};
    } catch (...) {
        return Result{Verdict::Fault, 0, "unknown exception"};
    }
}

void copy32(std::array<uint8_t, 32>& out, const uint8_t* in)
{
    std::copy(in, in + 32, out.begin());
}


std::vector<PegInCoin> to_pegins(const std::vector<PegInData>& in)
{
    std::vector<PegInCoin> out;
    out.reserve(in.size());
    for (const PegInData& p : in)
        out.emplace_back(p.amount, mw::Hash(p.kernel_id));
    return out;
}

std::vector<PegOutCoin> to_pegouts(const std::vector<PegOutData>& in)
{
    std::vector<PegOutCoin> out;
    out.reserve(in.size());
    for (const PegOutData& p : in)
        out.emplace_back(p.amount, CScript(p.script.begin(), p.script.end()));
    return out;
}

// A port of libmw's private BlockValidator::ValidatePegInCoins
// (node/BlockValidator.cpp:26-51), line for line.
void validate_pegin_coins(const mw::Block& block, const std::vector<PegInCoin>& pegInCoins)
{
    std::unordered_map<mw::Hash, CAmount> pegInAmounts;
    for (const PegInCoin& coin : pegInCoins) {
        const auto inserted = pegInAmounts.insert({coin.GetKernelID(), coin.GetAmount()});
        if (!inserted.second) {
            ThrowValidation(EConsensusError::PEGIN_MISMATCH);
        }
    }

    auto pegin_coins = block.GetPegIns();
    if (pegin_coins.size() != pegInAmounts.size()) {
        ThrowValidation(EConsensusError::PEGIN_MISMATCH);
    }

    for (const auto& pegin : pegin_coins) {
        auto pIter = pegInAmounts.find(pegin.GetKernelID());
        if (pIter == pegInAmounts.end() || pegin.GetAmount() != pIter->second) {
            ThrowValidation(EConsensusError::PEGIN_MISMATCH);
        }

        pegInAmounts.erase(pIter);
    }
}

// A port of libmw's private BlockValidator::ValidatePegOutCoins
// (node/BlockValidator.cpp:53-72), line for line.
void validate_pegout_coins(const mw::Block& block, const std::vector<PegOutCoin>& pegOutCoins)
{
    std::vector<PegOutCoin> mweb_pegouts = block.GetPegOuts();
    if (mweb_pegouts.size() != pegOutCoins.size()) {
        ThrowValidation(EConsensusError::PEGOUT_MISMATCH);
    }

    // A multiset: there can be multiple peg-outs with the same script and amount.
    std::multiset<PegOutCoin> hogex_pegouts(pegOutCoins.begin(), pegOutCoins.end());
    for (const auto& pegout : mweb_pegouts) {
        auto iter = hogex_pegouts.find(pegout);
        if (iter == hogex_pegouts.end()) {
            ThrowValidation(EConsensusError::PEGOUT_MISMATCH);
        }

        hogex_pegouts.erase(iter);
    }
}

// #15: what BlockValidator::ValidateBlock runs (node/BlockValidator.cpp:14-17),
// without its noexcept catch-all: every exception reaches guarded().
void validate_with_pegs(const mw::Block& block, const std::vector<PegInData>& pegins,
                        const std::vector<PegOutData>& pegouts)
{
    block.Validate();
    validate_pegin_coins(block, to_pegins(pegins));
    validate_pegout_coins(block, to_pegouts(pegouts));
}

Result rule_bad(const char* what) { return Result{Verdict::Bad, kRuleError, what}; }

// #11 then #12 (mweb_node.cpp:106-126): #11 over every kernel first, then
// #12 over every kernel. 0 when both hold. Step 4 and check_kernel_features
// both use it.
int feature_rule(const std::vector<Kernel>& kernels, uint32_t height,
                 uint32_t pegout_feature_height, uint32_t extradata_feature_height)
{
    if (height >= pegout_feature_height)
        for (const Kernel& k : kernels)
            if (!k.HasCanonicalPegOutFeature()) return 11;
    if (height >= extradata_feature_height)
        for (const Kernel& k : kernels)
            if (!k.HasCanonicalExtraDataFeature()) return 12;
    return 0;
}

uint8_t step_bit(int step) { return static_cast<uint8_t>(1u << (step - 1)); }

} // namespace

Result check_block(const uint8_t* data, size_t size, BlockInfo* info) noexcept
{
    return guarded([&] {
        auto block = parse<mw::Block>(data, size);
        if (info) {
            info->height = block->GetHeight();
            copy32(info->header_hash, block->GetHash().data());
            copy32(info->kernel_offset, block->GetKernelOffset().data());
        }
        block->Validate();
        return ok();
    });
}

Result check_block_sums(const uint8_t* data, size_t size,
                        const std::array<uint8_t, 32>& prev_kernel_offset) noexcept
{
    return guarded([&] {
        auto block = valid_block(data, size);
        KernelSumValidator::ValidateForBlock(block->GetTxBody(),
                                             block->GetKernelOffset(),
                                             BlindingFactor(prev_kernel_offset));
        return ok();
    });
}

Result check_tx(const uint8_t* data, size_t size) noexcept
{
    return guarded([&] {
        auto tx = parse<mw::Transaction>(data, size);
        tx->Validate();
        return ok();
    });
}

Result block_ids(const uint8_t* data, size_t size, BlockIds* out) noexcept
{
    return guarded([&] {
        auto block = valid_block(data, size);
        if (out) {
            const auto copy_ids = [](const std::vector<mw::Hash>& in, std::vector<Id>& to) {
                to.clear();
                to.reserve(in.size());
                for (const mw::Hash& h : in) {
                    Id id;
                    copy32(id, h.data());
                    to.push_back(id);
                }
            };
            const TxBody& body = block->GetTxBody();
            copy_ids(body.GetKernelIDs(), out->kernel_ids);
            copy_ids(body.GetOutputIDs(), out->output_ids);
            copy_ids(body.GetSpentIDs(), out->spent_ids);
        }
        return ok();
    });
}

void check_block_p2(const uint8_t* data, size_t size, const P2Request& req, P2Result* out) noexcept
{
    if (out == nullptr) return;
    P2Result& r = *out;
    r = P2Result{};
    // A step's Fault ends the job.
    const auto fault = [&](int step, const Result& res) {
        r.fault_step = step;
        r.fault_message = res.message;
        r.block = res;
    };

    // Step 1: parse.
    std::shared_ptr<const mw::Block> block;
    Result res = guarded([&] {
        block = parse<mw::Block>(data, size);
        r.info.height = block->GetHeight();
        copy32(r.info.header_hash, block->GetHash().data());
        copy32(r.info.kernel_offset, block->GetKernelOffset().data());
        return ok();
    });
    if (res.verdict == Verdict::Fault) return fault(kStepParse, res);
    if (res.verdict == Verdict::Bad) {
        r.block = res;   // kParseError: no P2 rule is named
        return;
    }
    r.steps_done |= step_bit(kStepParse);

    // Step 2: #8, libmw's header hash against the HogEx commitment.
    r.steps_done |= step_bit(kStepBinding);
    if (r.info.header_hash != req.expected_header_hash) {
        r.rule = 8;
        r.block = rule_bad("the MWEB header hash is not the one the HogEx commits to");
        return;
    }
    r.binding_match = true;

    // Step 3: #10, the kernel MMR (mweb_node.cpp:101-103).
    res = guarded([&] {
        return block->HasValidKernelMMR() ? ok() : rule_bad("MWEB kernel root doesn't match body");
    });
    if (res.verdict == Verdict::Fault) return fault(kStepKernelMmr, res);
    r.steps_done |= step_bit(kStepKernelMmr);
    if (res.verdict == Verdict::Bad) {
        r.rule = 10;
        r.block = res;
        return;
    }

    // Step 4: #11 then #12, every kernel (mweb_node.cpp:106-126).
    int feature = 0;
    res = guarded([&] {
        feature = feature_rule(block->GetKernels(), req.height, req.pegout_feature_height,
                               req.extradata_feature_height);
        if (feature == 11) return rule_bad("Pegout feature set without pegouts");
        if (feature == 12) return rule_bad("Extra data feature set without extra data");
        return ok();
    });
    if (res.verdict == Verdict::Fault) return fault(kStepFeatures, res);
    r.steps_done |= step_bit(kStepFeatures);
    if (res.verdict == Verdict::Bad) {
        r.rule = feature;
        r.block = res;
        return;
    }

    // Step 5: #15, Block::Validate and the peg checks (mweb_node.cpp:164-199).
    res = guarded([&] {
        validate_with_pegs(*block, req.pegins, req.pegouts);
        return ok();
    });
    if (res.verdict == Verdict::Fault) return fault(kStepValidate, res);
    r.steps_done |= step_bit(kStepValidate);
    r.block = res;
    if (res.verdict == Verdict::Bad) {
        r.rule = 15;
        return;
    }

    // Step 6: kernel sums against the parent's offset (V1's parent rule).
    if (req.sums) {
        r.sums = guarded([&] {
            KernelSumValidator::ValidateForBlock(block->GetTxBody(), block->GetKernelOffset(),
                                                 BlindingFactor(req.prev_kernel_offset));
            return ok();
        });
        r.sums_ran = true;
        if (r.sums.verdict == Verdict::Fault) {
            r.fault_step = kStepSums;
            r.fault_message = r.sums.message;
            return;
        }
    }
    r.steps_done |= step_bit(kStepSums);

    // Step 7: the fee and the supply change (TxBody.cpp:52-89).
    res = guarded([&] {
        const auto fee = block->GetTotalFee();
        const auto supply = block->GetSupplyChange();
        r.fee_present = static_cast<bool>(fee);
        r.fee = fee ? *fee : 0;
        r.supply_present = static_cast<bool>(supply);
        r.supply_change = supply ? *supply : 0;
        return ok();
    });
    if (res.verdict != Verdict::Ok) {
        r.fault_step = kStepAmounts;
        r.fault_message = res.message;
        return;
    }
    r.steps_done |= step_bit(kStepAmounts);

    // Step 8: #22, no input spends the frozen output (mweb_node.cpp:281-288).
    res = guarded([&] {
        if (req.has_frozen) {
            for (const Input& input : block->GetInputs()) {
                const mw::Hash& id = input.GetOutputID();
                if (std::equal(req.frozen_id.begin(), req.frozen_id.end(), id.vec().begin())) {
                    r.frozen_hit = true;
                    break;
                }
            }
        }
        return ok();
    });
    if (res.verdict != Verdict::Ok) {
        r.fault_step = kStepFrozen;
        r.fault_message = res.message;
        return;
    }
    r.steps_done |= step_bit(kStepFrozen);
    if (r.frozen_hit) r.rule = 22;
}

Result check_block_pegs(const uint8_t* data, size_t size, const std::vector<PegInData>& pegins,
                        const std::vector<PegOutData>& pegouts) noexcept
{
    return guarded([&] {
        auto block = parse<mw::Block>(data, size);
        validate_with_pegs(*block, pegins, pegouts);
        return ok();
    });
}

int reference_validate_block(const uint8_t* data, size_t size, const std::vector<PegInData>& pegins,
                             const std::vector<PegOutData>& pegouts) noexcept
{
    try {
        std::shared_ptr<const mw::Block> block = parse<mw::Block>(data, size);
        return BlockValidator::ValidateBlock(block, to_pegins(pegins), to_pegouts(pegouts)) ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

Result check_kernel_features(const uint8_t* data, size_t size, uint32_t height,
                             uint32_t pegout_feature_height, uint32_t extradata_feature_height,
                             int* rule) noexcept
{
    if (rule) *rule = 0;
    return guarded([&] {
        std::vector<unsigned char> buf(data, data + size);
        VectorReader reader(SER_NETWORK, PROTOCOL_VERSION, buf, 0);
        std::vector<Kernel> kernels;
        do {
            Kernel k;
            reader >> k;
            kernels.push_back(std::move(k));
        } while (!reader.empty());
        const int found = feature_rule(kernels, height, pegout_feature_height, extradata_feature_height);
        if (rule) *rule = found;
        return ok();
    });
}

} // namespace native
} // namespace mweb
} // namespace ltc
