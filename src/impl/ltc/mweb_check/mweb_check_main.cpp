// SPDX-License-Identifier: AGPL-3.0-or-later
// c2pool-ltc-mweb-check: runs libmw (ltc_mweb_native) on one copy of an
// MWEB block, for the advisory check in c2pool-ltc
// (src/impl/ltc/coin/mweb_advisor.hpp). One process per job: it sends
// `ready`, reads one request on fd 3, replies, and exits. Anything that
// ends this process (an abort, a signal, the address-space cap) ends one
// job, never the node.
//
// With `--state <dir>` after those arguments it is the process that holds
// the MWEB state (mweb_state_server.hpp): one for the node's lifetime. With
// `--tx` it is the process that checks transactions (mweb_tx_server.hpp).
#include "mweb_check_prologue.hpp"
#include "mweb_check_protocol.hpp"
#include "mweb_state_protocol.hpp"
#include "mweb_state_server.hpp"
#include "mweb_tx_protocol.hpp"
#include "mweb_tx_server.hpp"

#include "../mweb_native/mweb_native.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <unistd.h>

namespace {

using namespace ltc::mweb_check;
namespace native = ltc::mweb::native;

uint8_t verdict_byte(native::Verdict v)
{
    switch (v) {
    case native::Verdict::Ok: return kVerdictOk;
    case native::Verdict::Bad: return kVerdictBad;
    case native::Verdict::Fault: break;
    }
    return kVerdictFault;
}

// V1's job (a post without P2 data): check_block, the binding, the sums.
Reply run_job_v1(const RequestHeader& req, const std::vector<uint8_t>& bytes)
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

    const bool parsed = !(info.height == -1
                          && std::all_of(info.header_hash.begin(), info.header_hash.end(),
                                         [](uint8_t b) { return b == 0; }));
    if (!parsed) {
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

// P2's job: the helper steps 1-8 (check_block_p2).
Reply run_job(const RequestHeader& req, const std::vector<uint8_t>& bytes, const Trailer& trailer)
{
    Reply rep;
    rep.job_id = req.job_id;

    native::P2Request p2;
    p2.height = trailer.height;
    p2.expected_header_hash = req.expected_header_hash;
    p2.sums = req.kind == Kind::BlockSums;
    p2.prev_kernel_offset = req.prev_kernel_offset;
    p2.pegout_feature_height = req.pegout_feature_height;
    p2.extradata_feature_height = req.extradata_feature_height;
    p2.has_frozen = req.has_frozen;
    p2.frozen_id = req.frozen_id;
    p2.pegins.reserve(trailer.pegins.size());
    for (const TrailerPegIn& e : trailer.pegins) p2.pegins.push_back({e.amount, e.kernel_id});
    p2.pegouts.reserve(trailer.pegouts.size());
    for (const TrailerPegOut& e : trailer.pegouts) p2.pegouts.push_back({e.amount, e.script});

    native::P2Result r;
    native::check_block_p2(bytes.data(), bytes.size(), p2, &r);

    // V1's fields: the verdict of steps 1 and 3-5, the binding, the sums.
    rep.verdict = verdict_byte(r.block.verdict);
    rep.code = static_cast<uint8_t>(r.block.code);
    rep.message = cut_message(r.block.message);
    rep.height = r.info.height;
    rep.header_hash = r.info.header_hash;
    rep.kernel_offset = r.info.kernel_offset;
    const bool parsed = (r.steps_done & step_bit(native::kStepParse)) != 0;
    if (!parsed)
        rep.binding = Binding::NotParsed;
    else if (r.rule == 8)
        rep.binding = Binding::Mismatch;
    else
        rep.binding = Binding::Match;
    // The sums run only after steps 1-5 passed; a block job skips them.
    if (r.sums_ran) {
        rep.sums = r.sums.verdict == native::Verdict::Ok    ? Sums::Ok
                 : r.sums.verdict == native::Verdict::Bad   ? Sums::Bad
                                                            : Sums::Fault;
        rep.sums_code = static_cast<uint8_t>(r.sums.code);
        if (r.sums.verdict != native::Verdict::Ok) rep.message = cut_message(r.sums.message);
    } else if ((r.steps_done & step_bit(native::kStepValidate)) != 0 && r.rule != 15
               && req.kind == Kind::Block) {
        rep.sums = Sums::Skipped;
    } else {
        rep.sums = Sums::NotRun;
    }

    // P2's fields.
    rep.rule = static_cast<uint8_t>(r.rule);
    rep.steps_done = r.steps_done;
    rep.fault_step = static_cast<uint8_t>(r.fault_step);
    rep.fee_present = r.fee_present;
    rep.fee = r.fee;
    rep.supply_present = r.supply_present;
    rep.supply_change = r.supply_change;
    rep.frozen_hit = r.frozen_hit;
    // A fault after step 5 keeps steps 1-5's verdict; its text goes in
    // the message.
    if (r.fault_step > native::kStepValidate && r.fault_step != native::kStepSums)
        rep.message = cut_message("step " + std::to_string(r.fault_step) + ": " + r.fault_message);
    return rep;
}

// A busy host must not turn into timeouts, so not V1's 19.
constexpr int kStateNice = 10;

// argv: [0]-[3] as the first statements read them, [4] --state, [5] the
// directory, [6] --fresh or nothing.
int state_main(int argc, char** argv)
{
    const bool fresh = argc == 7 && std::strcmp(argv[6], "--fresh") == 0;
    if (argc != 6 && !fresh) return kExitUsage;
    Ready process = run_first_statements(4, argv, kStateNice);
    process.version = state::kStateProtocolVersion;
    return serve_state(kJobFd, argv[5], fresh, process);
}

// argv: [0]-[3] as above, [4] --tx.
int tx_main(int argc, char** argv)
{
    if (argc != 5) return kExitUsage;
    Ready process = run_first_statements(4, argv);
    process.version = tx::kTxProtocolVersion;
    return serve_transactions(kJobFd, process);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 4 && std::strcmp(argv[4], "--tx") == 0) _exit(tx_main(argc, argv));
    if (argc > 4 && std::strcmp(argv[4], "--state") == 0) _exit(state_main(argc, argv));
    run_prologue(argc, argv);

    uint8_t header[kRequestHeaderSize];
    if (!read_all(kJobFd, header, sizeof header)) _exit(kExitUsage);
    RequestHeader req;
    if (!decode_request_header(header, req)) _exit(kExitUsage);
    // Refused before the buffer is allocated.
    if (req.length > kMaxBlockBytes) _exit(kExitOversize);
    if (req.trailer_length > kMaxTrailerBytes) _exit(kExitOversize);
    std::vector<uint8_t> bytes(req.length);
    if (req.length > 0 && !read_all(kJobFd, bytes.data(), bytes.size())) _exit(kExitUsage);
    std::vector<uint8_t> trailer_bytes(req.trailer_length);
    if (req.trailer_length > 0 && !read_all(kJobFd, trailer_bytes.data(), trailer_bytes.size()))
        _exit(kExitUsage);
    Trailer trailer;
    if (req.p2 ? !decode_trailer(trailer_bytes.data(), trailer_bytes.size(), trailer)
               : req.trailer_length != 0)
        _exit(kExitUsage);

    const auto start = std::chrono::steady_clock::now();
    Reply rep = req.p2 ? run_job(req, bytes, trailer) : run_job_v1(req, bytes);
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
