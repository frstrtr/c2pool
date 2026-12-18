// SPDX-License-Identifier: AGPL-3.0-or-later
// c2pool-ltc-mweb-check: runs libmw (ltc_mweb_native) on one copy of an
// MWEB block, for the advisory check in c2pool-ltc
// (src/impl/ltc/coin/mweb_advisor.hpp). One process per job: it sends
// `ready`, reads one request on fd 3, replies, and exits. Anything that
// ends this process (an abort, a signal, the address-space cap) ends one
// job, never the node.
#include "mweb_check_prologue.hpp"
#include "mweb_check_protocol.hpp"

#include "../mweb_native/mweb_native.hpp"

#include <chrono>
#include <cstdint>
#include <vector>

#include <unistd.h>

namespace {

using namespace ltc::mweb_check;
namespace native = ltc::mweb::native;

bool all_zero(const Hash32& h)
{
    for (const uint8_t b : h)
        if (b != 0) return false;
    return true;
}

uint8_t verdict_byte(native::Verdict v)
{
    switch (v) {
    case native::Verdict::Ok: return kVerdictOk;
    case native::Verdict::Bad: return kVerdictBad;
    case native::Verdict::Fault: break;
    }
    return kVerdictFault;
}

Reply run_job(const RequestHeader& req, const std::vector<uint8_t>& bytes)
{
    Reply rep;
    rep.job_id = req.job_id;

    // check_block fills `info` only when the bytes parse.
    native::BlockInfo info;
    const native::Result block = native::check_block(bytes.data(), bytes.size(), &info);
    rep.verdict = verdict_byte(block.verdict);
    rep.code = static_cast<uint8_t>(block.code);
    rep.message = cut_message(block.message);
    rep.height = info.height;
    rep.header_hash = info.header_hash;
    rep.kernel_offset = info.kernel_offset;

    if (info.height == -1 && all_zero(info.header_hash)) {
        rep.binding = Binding::NotParsed;
        rep.sums = Sums::NotRun;
        return rep;
    }
    // The node sent the header hash the HogEx commits to, which c2pool's
    // parse of the same header bytes matched; a different hash here means
    // the two parsers read the header differently.
    if (info.header_hash != req.expected_header_hash) {
        rep.binding = Binding::Mismatch;
        rep.sums = Sums::NotRun;
        return rep;
    }
    rep.binding = Binding::Match;
    if (block.verdict != native::Verdict::Ok) {
        rep.sums = Sums::NotRun;
        return rep;
    }
    if (req.kind == Kind::Block) {
        rep.sums = Sums::Skipped;
        return rep;
    }
    const native::Result sums =
        native::check_block_sums(bytes.data(), bytes.size(), req.prev_kernel_offset);
    rep.sums = sums.verdict == native::Verdict::Ok    ? Sums::Ok
             : sums.verdict == native::Verdict::Bad   ? Sums::Bad
                                                      : Sums::Fault;
    rep.sums_code = static_cast<uint8_t>(sums.code);
    if (sums.verdict != native::Verdict::Ok) rep.message = cut_message(sums.message);
    return rep;
}

} // namespace

int main(int argc, char** argv)
{
    run_prologue(argc, argv);

    uint8_t header[kRequestHeaderSize];
    if (!read_all(kJobFd, header, sizeof header)) _exit(kExitUsage);
    RequestHeader req;
    if (!decode_request_header(header, req)) _exit(kExitUsage);
    // Refused before the buffer is allocated.
    if (req.length > kMaxBlockBytes) _exit(kExitOversize);
    std::vector<uint8_t> bytes(req.length);
    if (req.length > 0 && !read_all(kJobFd, bytes.data(), bytes.size())) _exit(kExitUsage);

    const auto start = std::chrono::steady_clock::now();
    Reply rep = run_job(req, bytes);
    rep.elapsed_us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start).count());
    rep.vm_peak_kb = proc_status_kb("VmPeak");
    rep.vm_hwm_kb = proc_status_kb("VmHWM");

    const std::vector<uint8_t> out = encode_reply(rep);
    write_all(kJobFd, out.data(), out.size());
    // No destructors: libmw's static contexts and caches hold nothing that
    // needs flushing.
    _exit(0);
}
