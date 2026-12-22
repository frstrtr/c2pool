// SPDX-License-Identifier: AGPL-3.0-or-later
// The first statements of c2pool-ltc-mweb-check, in their own source file:
// the helper and every test helper link this one copy, so the tests run
// the statements the helper runs.
#pragma once

#include "mweb_check_protocol.hpp"

#include <cstddef>
#include <cstdint>

namespace ltc {
namespace mweb_check {

// argv: [0] path, [1] the node's pid (its getpid()), [2] the RLIMIT_AS cap
// in bytes, [3] the protocol version.
//
// Steps 1-7, in this order, before the helper reads any job bytes:
//   1. PR_SET_PDEATHSIG SIGKILL; getppid() must be the argv pid (else exit 3);
//   2. only fds 0-3 may be open (else exit 5);
//   3. oom_score_adj 1000 (else exit 6);
//   4. not dumpable, RLIMIT_CORE 0;
//   5. RLIMIT_AS at the cap (else exit 4); skipped in a sanitizer build and
//      when VmSize already exceeds the cap, which `ready` reports;
//   6. nice `nice_value`;
//   7. SIGPIPE ignored.
// Every /proc/self write and the fd-directory read come before step 4:
// once the process is not dumpable, its /proc/self files belong to root.
// Returns the values `ready` reports; on a failure the process exits with
// the step's status and this does not return.
Ready run_first_statements(int argc, char** argv, int nice_value = 19) noexcept;

// Step 8: sends `ready` on fd 3 (exit 8 when it cannot).
void send_ready(const Ready& ready) noexcept;

// Steps 1-8.
Ready run_prologue(int argc, char** argv) noexcept;

// Whole-buffer I/O on a blocking fd, retried on EINTR. read_all is false
// on EOF or an error.
bool write_all(int fd, const void* data, size_t size) noexcept;
bool read_all(int fd, void* data, size_t size) noexcept;

// The "<key>:  <n> kB" field of /proc/self/status; 0 when absent.
uint64_t proc_status_kb(const char* key) noexcept;

} // namespace mweb_check
} // namespace ltc
