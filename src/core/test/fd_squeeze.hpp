// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Test helper: holds the process at its descriptor limit. Lowers the soft
// RLIMIT_NOFILE to a little above the highest descriptor in use, then opens
// /dev/null until open() fails with EMFILE, so the next accept() fails with
// EMFILE too. release(n) frees n; the destructor frees all and restores the
// limit. Linux only (reads /proc/self/fd).

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

struct FdSqueeze
{
    rlimit old{};
    std::vector<int> held;
    bool ok = false;

    FdSqueeze()
    {
        if (getrlimit(RLIMIT_NOFILE, &old) != 0)
            return;
        long maxfd = 0;
        if (DIR* d = opendir("/proc/self/fd")) {
            while (dirent* e = readdir(d))
                maxfd = std::max(maxfd, std::strtol(e->d_name, nullptr, 10));
            closedir(d);
        }
        rlimit lowered = old;
        lowered.rlim_cur = std::min<rlim_t>(old.rlim_cur, static_cast<rlim_t>(maxfd + 64));
        if (setrlimit(RLIMIT_NOFILE, &lowered) != 0)
            return;
        int err = 0;
        for (;;) {
            const int fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (fd < 0) { err = errno; break; }
            held.push_back(fd);
        }
        ok = (err == EMFILE) && !held.empty();
    }

    void release(size_t n)
    {
        while (n-- > 0 && !held.empty()) {
            ::close(held.back());
            held.pop_back();
        }
    }

    ~FdSqueeze()
    {
        release(held.size());
        setrlimit(RLIMIT_NOFILE, &old);
    }

    FdSqueeze(const FdSqueeze&) = delete;
    FdSqueeze& operator=(const FdSqueeze&) = delete;
};
