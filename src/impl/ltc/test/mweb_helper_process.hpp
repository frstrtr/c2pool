// SPDX-License-Identifier: AGPL-3.0-or-later
// c2pool-ltc-mweb-check in one of its long-lived modes, started as the node
// starts it, and the node's end of its socket. For the tests of its servers.
#pragma once

#include "../mweb_check/mweb_check_protocol.hpp"

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace mweb_helper_test {

namespace mc = ltc::mweb_check;

class HelperProcess
{
public:
    HelperProcess() = default;
    ~HelperProcess() { kill(); }
    HelperProcess(const HelperProcess&) = delete;
    HelperProcess& operator=(const HelperProcess&) = delete;

    // `mode`: the arguments after the node's pid, the memory cap and the
    // protocol's version.
    void spawn(uint8_t version, const std::vector<std::string>& mode, uint64_t cap = uint64_t{1} << 30)
    {
        kill();
        // Another build of it can be named, to see that these tests notice.
        const char* const other = std::getenv("MWEB_CHECK_HELPER_PATH");
        const std::string path = other != nullptr ? other : MWEB_CHECK_HELPER;
        std::vector<std::string> args = {path, std::to_string(::getpid()), std::to_string(cap),
                                         std::to_string(static_cast<unsigned>(version))};
        args.insert(args.end(), mode.begin(), mode.end());
        std::vector<char*> argv;
        for (std::string& a : args) argv.push_back(&a[0]);
        argv.push_back(nullptr);
        char* envp[] = {nullptr};

        int sv[2];
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
        posix_spawn_file_actions_t fa;
        ASSERT_EQ(::posix_spawn_file_actions_init(&fa), 0);
        // dup2 onto itself would keep the close-on-exec flag.
        const int child = ::fcntl(sv[1], F_DUPFD_CLOEXEC, 10);
        ::posix_spawn_file_actions_adddup2(&fa, child, mc::kJobFd);
        ::posix_spawn_file_actions_addclosefrom_np(&fa, mc::kJobFd + 1);
        pid_t started = -1;
        const int rc = ::posix_spawn(&started, path.c_str(), &fa, nullptr, argv.data(), envp);
        ::posix_spawn_file_actions_destroy(&fa);
        ::close(sv[1]);
        ::close(child);
        ASSERT_EQ(rc, 0) << path;
        m_pid = started;
        m_fd = sv[0];
    }

    bool send(const std::vector<uint8_t>& bytes)
    {
        size_t at = 0;
        while (at < bytes.size()) {
            const ssize_t n = ::send(m_fd, bytes.data() + at, bytes.size() - at, MSG_NOSIGNAL);
            if (n <= 0) return false;
            at += static_cast<size_t>(n);
        }
        return true;
    }
    // False at the end of the stream, or after two minutes.
    bool receive(std::vector<uint8_t>& bytes)
    {
        size_t at = 0;
        while (at < bytes.size()) {
            struct pollfd p = {m_fd, POLLIN, 0};
            if (::poll(&p, 1, 120000) <= 0) return false;
            const ssize_t n = ::recv(m_fd, bytes.data() + at, bytes.size() - at, 0);
            if (n <= 0) return false;
            at += static_cast<size_t>(n);
        }
        return true;
    }
    std::string receive_text(size_t n)
    {
        std::vector<uint8_t> b(n);
        EXPECT_TRUE(receive(b));
        return std::string(b.begin(), b.end());
    }

    // Closes the node's end and waits.
    int close_and_wait()
    {
        hang_up();
        return exit_status();
    }
    void hang_up()
    {
        if (m_fd >= 0) ::close(m_fd);
        m_fd = -1;
    }
    // The exit status, or 1000 + the signal.
    int exit_status()
    {
        if (m_pid < 0) return m_status;
        int st = 0;
        // One that does not end within two minutes is ended: 1000 + SIGKILL.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(2);
        for (;;) {
            const pid_t got = ::waitpid(m_pid, &st, WNOHANG);
            if (got == m_pid || (got < 0 && errno != EINTR)) break;
            if (std::chrono::steady_clock::now() > deadline) ::kill(m_pid, SIGKILL);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        m_pid = -1;
        return m_status = WIFEXITED(st) ? WEXITSTATUS(st) : 1000 + WTERMSIG(st);
    }
    void kill()
    {
        if (m_pid > 0) ::kill(m_pid, SIGKILL);
        if (m_pid > 0) exit_status();
        hang_up();
    }
    pid_t pid() const { return m_pid; }
    // Only to a helper that was started: kill(-1) is every process of the user.
    bool signal(int sig) const { return m_pid > 0 && ::kill(m_pid, sig) == 0; }

private:
    pid_t m_pid = -1;
    int m_fd = -1;
    int m_status = -1;
};

} // namespace mweb_helper_test
