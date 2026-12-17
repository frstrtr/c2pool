// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_native.hpp"

#include <mw/consensus/KernelSumValidator.h>
#include <mw/exceptions/CryptoException.h>
#include <mw/exceptions/DeserializationException.h>
#include <mw/exceptions/ValidationException.h>
#include <mw/models/block/Block.h>
#include <mw/models/tx/Transaction.h>
#include <streams.h>
#include <version.h>

#include <algorithm>
#include <exception>
#include <ios>
#include <memory>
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

} // namespace native
} // namespace mweb
} // namespace ltc
