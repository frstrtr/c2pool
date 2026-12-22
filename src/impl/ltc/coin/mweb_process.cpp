// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_process.hpp"

#if defined(__linux__) && defined(LTC_MWEB_HAVE_ADDCLOSEFROM)

#include "../mweb_check/mweb_check_protocol.hpp"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace ltc {
namespace coin {
namespace {

// The four fds of a spawn must not be 0-3, the child's targets.
int lift_fd(int fd)
{
    if (fd >= 4) return fd;
    const int n = ::fcntl(fd, F_DUPFD_CLOEXEC, 4);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return n;
}

int spawn_with(const std::vector<std::string>& args, int child_sock, int child_err, int& pid_out)
{
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const std::string& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    // The helper gets an empty environment: nothing it reads comes from
    // the node's.
    char* envp[] = {nullptr};

    posix_spawn_file_actions_t fa;
    posix_spawnattr_t at;
    int rc = ::posix_spawn_file_actions_init(&fa);
    if (rc != 0) return rc;
    rc = ::posix_spawnattr_init(&at);
    if (rc == 0) {
        sigset_t all, none;
        sigfillset(&all);
        sigdelset(&all, SIGKILL);
        sigdelset(&all, SIGSTOP);
        sigemptyset(&none);
        const int job_fd = ltc::mweb_check::kJobFd;
        if (rc == 0) rc = ::posix_spawn_file_actions_adddup2(&fa, child_sock, job_fd);
        if (rc == 0) rc = ::posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
        if (rc == 0) rc = ::posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
        if (rc == 0) rc = ::posix_spawn_file_actions_adddup2(&fa, child_err, 2);
        if (rc == 0) rc = ::posix_spawn_file_actions_addclosefrom_np(&fa, job_fd + 1);
        if (rc == 0)
            rc = ::posix_spawnattr_setflags(&at,
                                            POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
        if (rc == 0) rc = ::posix_spawnattr_setpgroup(&at, 0);
        if (rc == 0) rc = ::posix_spawnattr_setsigdefault(&at, &all);
        if (rc == 0) rc = ::posix_spawnattr_setsigmask(&at, &none);
        pid_t pid = -1;
        if (rc == 0) rc = ::posix_spawn(&pid, argv[0], &fa, &at, argv.data(), envp);
        if (rc == 0) pid_out = static_cast<int>(pid);
        ::posix_spawnattr_destroy(&at);
    }
    ::posix_spawn_file_actions_destroy(&fa);
    return rc;
}

} // namespace

int spawn_mweb_process(const std::vector<std::string>& args, MwebProcess& out)
{
    int sv[2] = {-1, -1};
    int ep[2] = {-1, -1};
    int rc = 0;
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        rc = errno;
    } else if (::pipe2(ep, O_CLOEXEC) != 0) {
        rc = errno;
    } else {
        for (int* fd : {&sv[0], &sv[1], &ep[0], &ep[1]}) {
            *fd = lift_fd(*fd);
            if (*fd < 0 && rc == 0) rc = errno;
        }
    }
    int pid = -1;
    if (rc == 0) rc = spawn_with(args, sv[1], ep[1], pid);
    // The child's ends close at once, so a dead helper gives EOF.
    for (int fd : {sv[1], ep[1]})
        if (fd >= 0) ::close(fd);
    if (rc != 0) {
        for (int fd : {sv[0], ep[0]})
            if (fd >= 0) ::close(fd);
        return rc;
    }
    for (int fd : {sv[0], ep[0]}) ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    out.pid = pid;
    out.sock = sv[0];
    out.err = ep[0];
    return 0;
}

bool mweb_resource_errno(int e) noexcept
{
    return e == EMFILE || e == ENFILE || e == EAGAIN || e == ENOMEM;
}

std::string mweb_status_text(int status)
{
    if (WIFEXITED(status)) return "exit " + std::to_string(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) return "signal " + std::to_string(WTERMSIG(status));
    return "status " + std::to_string(status);
}

} // namespace coin
} // namespace ltc

#endif
