// SPDX-License-Identifier: AGPL-3.0-or-later
// ltc_mweb_check_test_helper: a stand-in for c2pool-ltc-mweb-check in the
// MWEB advisor KATs (mweb_advisor_kat_test.cpp). It runs the production
// first statements (ltc_mweb_check_prologue), then behaves as its kind:
// the part of its file name after "kind-" (the tests start it through
// symlinks named kind-<kind>). It links no libmw: its replies are made up.
//
// Kinds:
//   ok            reply Ok (binding match, sums skipped or ok by job kind)
//   verdict_bad   reply Bad, code 1 (rule)
//   abort_mid     abort() after reading the request header
//   kill_mid      SIGKILL itself after reading the request header
//   hang          read the request, write its pid to "<argv[0]>.pid",
//                 then sleep until killed
//   garbage       read the request, write 112 bytes that are not a reply
//   reply_hang    reply Ok, then sleep with fd 3 open
//   exit_ready    run the first statements, exit 1 before `ready`
//   header_exit   exit 0 right after the request header (the body send
//                 then fails)
//   stderr_mb     write 1 MiB to fd 2, then reply Ok
//   bad_version   send `ready` with the protocol version + 1
//   pid_report    reply Ok with its own pid in the reply's elapsed_us
//   env_empty     reply Ok when started with no environment entries,
//                 else Bad, code 1 (rule)
#include "mweb_check_prologue.hpp"
#include "mweb_check_protocol.hpp"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

extern char** environ;

namespace {

using namespace ltc::mweb_check;

// The kind is the name after "kind-" of argv[0] or of the first link
// in its symlink chain that carries one.
std::string kind_of(const char* argv0)
{
    const std::string prefix = "kind-";
    std::string path = argv0 ? argv0 : "";
    for (int hop = 0; hop < 8 && !path.empty(); ++hop) {
        const size_t slash = path.rfind('/');
        const std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
        if (base.compare(0, prefix.size(), prefix) == 0) return base.substr(prefix.size());
        char target[4096];
        const ssize_t n = ::readlink(path.c_str(), target, sizeof target - 1);
        if (n <= 0) break;
        target[n] = '\0';
        std::string next(target);
        if (next[0] != '/' && slash != std::string::npos) next = path.substr(0, slash + 1) + next;
        path = next;
    }
    return "ok";
}

[[noreturn]] void sleep_forever()
{
    for (;;) pause();
}

bool read_request(RequestHeader& req, std::vector<uint8_t>& bytes, bool body)
{
    uint8_t header[kRequestHeaderSize];
    if (!read_all(kJobFd, header, sizeof header)) return false;
    if (!decode_request_header(header, req)) return false;
    if (!body) return true;
    if (req.length > kMaxBlockBytes) _exit(kExitOversize);
    bytes.resize(req.length);
    return req.length == 0 || read_all(kJobFd, bytes.data(), bytes.size());
}

void reply(const RequestHeader& req, uint8_t verdict, uint8_t code, uint64_t extra)
{
    Reply rep;
    rep.job_id = req.job_id;
    rep.verdict = verdict;
    rep.code = code;
    rep.binding = Binding::Match;
    rep.header_hash = req.expected_header_hash;
    rep.sums = verdict != kVerdictOk          ? Sums::NotRun
             : req.kind == Kind::BlockSums    ? Sums::Ok
                                              : Sums::Skipped;
    rep.height = 1;
    rep.elapsed_us = extra;
    rep.vm_peak_kb = proc_status_kb("VmPeak");
    rep.vm_hwm_kb = proc_status_kb("VmHWM");
    if (verdict != kVerdictOk) rep.message = "test helper: made-up verdict";
    const std::vector<uint8_t> out = encode_reply(rep);
    write_all(kJobFd, out.data(), out.size());
}

} // namespace

int main(int argc, char** argv)
{
    const std::string kind = kind_of(argc > 0 ? argv[0] : nullptr);

    if (kind == "exit_ready") {
        run_first_statements(argc, argv);
        _exit(1);
    }
    if (kind == "bad_version") {
        Ready r = run_first_statements(argc, argv);
        r.version = static_cast<uint8_t>(kProtocolVersion + 1);
        send_ready(r);
        sleep_forever();
    }
    run_prologue(argc, argv);

    RequestHeader req;
    std::vector<uint8_t> bytes;
    if (kind == "abort_mid" || kind == "kill_mid" || kind == "header_exit") {
        if (!read_request(req, bytes, false)) _exit(kExitUsage);
        if (kind == "abort_mid") std::abort();
        if (kind == "kill_mid") raise(SIGKILL);
        _exit(0);
    }
    if (!read_request(req, bytes, true)) _exit(kExitUsage);
    if (kind == "hang") {
        // The pid goes to "<argv[0]>.pid" (beside the kind link): the
        // helper has no environment to carry a path.
        // Owner-only file (0600).
        const std::string f = std::string(argc > 0 && argv[0] ? argv[0] : "") + ".pid";
        const int fd = ::open(f.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const std::string line = std::to_string(static_cast<int>(getpid())) + "\n";
            const ssize_t n = ::write(fd, line.data(), line.size());
            (void)n;
            ::close(fd);
        }
        sleep_forever();
    }
    if (kind == "env_empty") {
        // Ok only when the helper was started with no environment at all.
        reply(req, environ != nullptr && environ[0] != nullptr ? kVerdictBad : kVerdictOk,
              environ != nullptr && environ[0] != nullptr ? 1 : 0, 0);
        _exit(0);
    }
    if (kind == "garbage") {
        std::vector<uint8_t> junk(kReplyFixedSize, 0x5a);
        write_all(kJobFd, junk.data(), junk.size());
        _exit(0);
    }
    if (kind == "stderr_mb") {
        std::vector<char> mib(1u << 20, 'e');
        write_all(2, mib.data(), mib.size());
    }
    if (kind == "verdict_bad") {
        reply(req, kVerdictBad, 1, 0);
        _exit(0);
    }
    if (kind == "pid_report") {
        reply(req, kVerdictOk, 0, static_cast<uint64_t>(getpid()));
        _exit(0);
    }
    reply(req, kVerdictOk, 0, 0);
    if (kind == "reply_hang") sleep_forever();
    _exit(0);
}
