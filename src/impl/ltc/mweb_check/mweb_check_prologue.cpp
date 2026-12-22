// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_check_prologue.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

// An AddressSanitizer build reserves terabytes of address space for its
// shadow memory, so no RLIMIT_AS cap can hold. GCC 13 has no
// __has_feature, so that test sits in its own block.
#if defined(__SANITIZE_ADDRESS__)
#  define LTC_MWEB_CHECK_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define LTC_MWEB_CHECK_ASAN 1
#  endif
#endif

namespace ltc {
namespace mweb_check {
namespace {

[[noreturn]] void quit(int status) noexcept
{
    _exit(status);
}

bool parse_u64(const char* s, uint64_t& out) noexcept
{
    if (s == nullptr || *s == '\0') return false;
    uint64_t v = 0;
    for (; *s != '\0'; ++s) {
        if (*s < '0' || *s > '9') return false;
        const uint64_t d = static_cast<uint64_t>(*s - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

// Reads a whole small /proc file into `buf` (NUL-terminated); -1 on error.
long read_small_file(const char* path, char* buf, size_t cap) noexcept
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t used = 0;
    while (used + 1 < cap) {
        const ssize_t n = read(fd, buf + used, cap - 1 - used);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        used += static_cast<size_t>(n);
    }
    close(fd);
    buf[used] = '\0';
    return static_cast<long>(used);
}

int32_t read_oom_score_adj() noexcept
{
    char buf[32];
    if (read_small_file("/proc/self/oom_score_adj", buf, sizeof buf) <= 0) return INT32_MIN;
    return static_cast<int32_t>(std::strtol(buf, nullptr, 10));
}

} // namespace

Ready run_first_statements(int argc, char** argv, int nice_value) noexcept
{
    // 1. Parent death. PDEATHSIG first, so the getppid() check covers the
    //    time since the spawn.
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) quit(kExitParent);
    uint64_t parent = 0, cap = 0, version = 0;
    if (argc != 4 || !parse_u64(argv[1], parent) || !parse_u64(argv[2], cap)
        || !parse_u64(argv[3], version))
        quit(kExitUsage);
    if (static_cast<uint64_t>(getppid()) != parent) quit(kExitParent);

    // 2. Fail closed on any inherited fd: only 0-3 (and the directory's
    //    own fd) may be open. The helper does not close leaked fds itself.
    {
        DIR* dir = opendir("/proc/self/fd");
        if (dir == nullptr) quit(kExitFds);
        const int own = dirfd(dir);
        bool clean = true;
        while (struct dirent* e = readdir(dir)) {
            if (e->d_name[0] == '.') continue;
            uint64_t fd = 0;
            if (!parse_u64(e->d_name, fd)) { clean = false; break; }
            if (fd <= 3 || static_cast<int>(fd) == own) continue;
            clean = false;
            break;
        }
        closedir(dir);
        if (!clean) quit(kExitFds);
    }

    // 3. A host OOM takes the helper before the node. Raising the value
    //    needs no privilege.
    {
        const int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
        if (fd < 0) quit(kExitOomAdj);
        const bool written = write(fd, "1000", 4) == 4;
        close(fd);
        if (!written) quit(kExitOomAdj);
    }

    // 4. No core dump.
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    const struct rlimit no_core = {0, 0};
    setrlimit(RLIMIT_CORE, &no_core);

    // 5. Address-space cap: a job that needs more ends this process only.
    Ready ready;
    ready.version = kProtocolVersion;
#if defined(LTC_MWEB_CHECK_ASAN)
    ready.cap_off = CapOff::Sanitizer;
#else
    // Other sanitizers reserve large address space too; a process already
    // past the cap would fail its next mapping.
    if (proc_status_kb("VmSize") * 1024 > cap) ready.cap_off = CapOff::VmSize;
#endif
    if (ready.cap_off == CapOff::None) {
        const struct rlimit as_cap = {static_cast<rlim_t>(cap), static_cast<rlim_t>(cap)};
        if (setrlimit(RLIMIT_AS, &as_cap) != 0) quit(kExitAsCap);
        ready.as_cap = cap;
    }

    // 6. The check gives way to the node.
    setpriority(PRIO_PROCESS, 0, nice_value);

    // 7. A write to a closed socket returns EPIPE instead of a signal.
    signal(SIGPIPE, SIG_IGN);

    // What `ready` reports, read back. /proc/self/oom_score_adj has mode
    // 0644, so it stays readable after step 4.
    ready.dumpable = static_cast<uint8_t>(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
    struct rlimit core = {0, 0};
    getrlimit(RLIMIT_CORE, &core);
    ready.core_limit = static_cast<uint64_t>(core.rlim_cur);
    errno = 0;
    const int nice_now = getpriority(PRIO_PROCESS, 0);
    ready.nice = errno == 0 ? nice_now : INT32_MIN;
    ready.oom_score_adj = read_oom_score_adj();
    (void)version;  // the node compares the version `ready` sends
    return ready;
}

void send_ready(const Ready& ready) noexcept
{
    const auto bytes = encode_ready(ready);
    if (!write_all(kJobFd, bytes.data(), bytes.size())) quit(kExitUsage);
}

Ready run_prologue(int argc, char** argv) noexcept
{
    const Ready ready = run_first_statements(argc, argv);
    send_ready(ready);
    return ready;
}

bool write_all(int fd, const void* data, size_t size) noexcept
{
    const auto* p = static_cast<const uint8_t*>(data);
    while (size > 0) {
        const ssize_t n = write(fd, p, size);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

bool read_all(int fd, void* data, size_t size) noexcept
{
    auto* p = static_cast<uint8_t*>(data);
    while (size > 0) {
        const ssize_t n = read(fd, p, size);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

uint64_t proc_status_kb(const char* key) noexcept
{
    char buf[8192];
    if (read_small_file("/proc/self/status", buf, sizeof buf) <= 0) return 0;
    const size_t key_len = std::strlen(key);
    for (const char* line = buf; *line != '\0';) {
        if (std::strncmp(line, key, key_len) == 0 && line[key_len] == ':')
            return static_cast<uint64_t>(std::strtoull(line + key_len + 1, nullptr, 10));
        const char* next = std::strchr(line, '\n');
        if (next == nullptr) break;
        line = next + 1;
    }
    return 0;
}

} // namespace mweb_check
} // namespace ltc
