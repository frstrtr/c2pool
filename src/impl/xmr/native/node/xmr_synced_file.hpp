// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/node/xmr_synced_file.hpp
//
// ONE FILE WRITTEN SO THAT IT IS WHOLE after a kill and after a power cut:
//
//   the bytes to `<path>.tmp` (a short write is continued), a sync of that
//   file, its close, the rename over `path`, a sync of the directory.
//
// A kill at any point leaves the old file or the new one. The file is synced
// before the rename, so a name never stands for bytes that are not on the disk;
// the directory is synced after it, so a later write cannot reach the disk
// while this rename does not. A directory whose sync fails is asked once more
// (sync_dir_of). A second call that succeeds is taken for the sync of all that
// was renamed before it: that is the file system's promise, not shown here. One
// that refuses both cannot be synced.
//
// The bytes are taken by pointer and size and are not copied: a chain image is
// large, and a stop may come because the memory is short.
//
// Each error comes back with its step. A write that fails before the rename
// leaves the old file as it was and takes its `<path>.tmp` away; one whose
// rename was done and whose directory could not be synced leaves the new file in
// its place (in_place()).
//
// core/durable_file.hpp, the helper the coins share, does not fit: it makes
// owner-only files (these keep the mode a stream gives them), takes a
// std::string (a copy of the image), writes with one call, names no step and
// does not sync the directory.
//
// Windows: as that helper does it (_commit for the sync, a rename that replaces
// its target); the directory has no sync of its own there, and a rename's error
// is the system's own number, translated to an errno where it has one.
//
// SyncedFileSys holds the system calls, one each, so that a test can see their
// order, cut the write short after any of them, or let one fail.
//
// Header-only. STL + the platform's file calls.
// ---------------------------------------------------------------------------
#pragma once

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <system_error>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#if defined(_WIN32)
#include <io.h>
#include <share.h>
#else
#include <unistd.h>
#endif

namespace c2pool::xmr::native::rt {

enum class SyncedFileStep { None, Open, Write, Sync, Close, Rename, DirSync };

struct SyncedFileResult {
    SyncedFileStep failed = SyncedFileStep::None;
    int            err    = 0;   // the failed step's errno (0, -1: it gave none)

    bool ok() const noexcept { return failed == SyncedFileStep::None; }
    // `path` names the new bytes.
    bool in_place() const noexcept { return ok() || failed == SyncedFileStep::DirSync; }
};

// ": <the system's words for err>", or nothing when the step gave no errno.
inline std::string synced_file_errno_text(int err) {
    return err <= 0 ? std::string() : std::string(": ") + std::strerror(err);
}

// The system calls. sync, close, rename_over and sync_dir return 0 or an errno (rename_over -1: an error without one).
struct SyncedFileSys {
    // The file at `path`, created or emptied. A new one has the mode 0644 under the umask: nobody but its owner writes
    // it, whatever the umask. Its descriptor, or -1 with `err` set.
    int open_trunc(const std::string& path, int& err) {
#if defined(_WIN32)
        int fd = -1;
        const errno_t e = ::_sopen_s(&fd, path.c_str(), _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY | _O_NOINHERIT,
                                     _SH_DENYNO, _S_IREAD | _S_IWRITE);
        if (e != 0) { err = e; return -1; }
        return fd;
#else
        int fd = -1;
        do {
            fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) err = errno;
        return fd;
#endif
    }

    // One write: the bytes it took (they may be fewer than `n`), or -1 with `err` set.
    std::ptrdiff_t write_some(int fd, const unsigned char* p, std::size_t n, int& err) {
#if defined(_WIN32)
        const unsigned int take = n > static_cast<std::size_t>(INT_MAX) ? static_cast<unsigned int>(INT_MAX)
                                                                        : static_cast<unsigned int>(n);
        const int w = ::_write(fd, p, take);
        if (w < 0) err = errno;
        return w;
#else
        ssize_t w = -1;
        do {
            w = ::write(fd, p, n);
        } while (w < 0 && errno == EINTR);
        if (w < 0) err = errno;
        return static_cast<std::ptrdiff_t>(w);
#endif
    }

    int sync(int fd) {
#if defined(_WIN32)
        return ::_commit(fd) == 0 ? 0 : errno;
#else
        int r = -1;
        do {
            r = ::fsync(fd);
        } while (r != 0 && errno == EINTR);
        return r == 0 ? 0 : errno;
#endif
    }

    // Called once: the descriptor is gone whatever close returns, and an interrupted one has closed it.
    int close(int fd) {
#if defined(_WIN32)
        return ::_close(fd) == 0 ? 0 : errno;
#else
        return ::close(fd) == 0 || errno == EINTR ? 0 : errno;
#endif
    }

    int rename_over(const std::string& from, const std::string& to) {
        std::error_code ec;
        std::filesystem::rename(from, to, ec);
        if (!ec) return 0;
        const std::error_condition c = ec.default_error_condition();
        return c.category() == std::generic_category() ? c.value() : -1;
    }

    // The directory that holds `path`. A file system that offers no sync of a directory answers EINVAL or ENOTSUP:
    // there is nothing more to ask of it.
    int sync_dir(const std::string& path) {
#if defined(_WIN32)
        (void)path;
        return 0;
#else
        const std::filesystem::path parent = std::filesystem::path(path).parent_path();
        const std::string dir = parent.empty() ? std::string(".") : parent.string();
        int fd = -1;
        do {
            fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) return errno;
        const int e = sync(fd);
        (void)::close(fd);
        return e == EINVAL || e == ENOTSUP ? 0 : e;
#endif
    }

    void remove(const std::string& path) {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }

    // The bytes this user can still write on the file system that holds `path`; no limit where it does not say.
    std::uint64_t room(const std::string& path) {
        const std::filesystem::path parent = std::filesystem::path(path).parent_path();
        std::error_code ec;
        const std::filesystem::space_info s = std::filesystem::space(parent.empty() ? std::filesystem::path(".") : parent, ec);
        return ec ? std::numeric_limits<std::uint64_t>::max() : static_cast<std::uint64_t>(s.available);
    }

    // Called before a file that could not be read is looked at once more. Nothing is done here: a test sees it.
    void look_again(const std::string& path) { (void)path; }
};

// The sync of the directory that holds `path`, asked for once more when it fails. An errno: it failed both times.
template <class Sys>
int sync_dir_of(const std::string& path, Sys& sys) {
    return sys.sync_dir(path) == 0 ? 0 : sys.sync_dir(path);
}

// Writes `size` bytes at `data` to `path` as the header says. The directory must exist. O(size).
template <class Sys>
SyncedFileResult write_synced_file(const std::string& path, const void* data, std::size_t size, Sys& sys) {
    const std::string tmp = path + ".tmp";
    int err = 0;
    const int fd = sys.open_trunc(tmp, err);
    if (fd < 0) return SyncedFileResult{SyncedFileStep::Open, err};

    SyncedFileStep failed = SyncedFileStep::None;
    const unsigned char* p = static_cast<const unsigned char*>(data);
    std::size_t left = size;
    while (left != 0) {
        const std::ptrdiff_t n = sys.write_some(fd, p, left, err);
        if (n <= 0) { failed = SyncedFileStep::Write; break; }   // 0: the system takes no more
        p += n;
        left -= static_cast<std::size_t>(n);
    }
    if (failed == SyncedFileStep::None) {
        err = sys.sync(fd);
        if (err != 0) failed = SyncedFileStep::Sync;
    }
    const int closed = sys.close(fd);
    if (failed == SyncedFileStep::None && closed != 0) {
        err = closed;
        failed = SyncedFileStep::Close;
    }
    if (failed == SyncedFileStep::None) {
        err = sys.rename_over(tmp, path);
        if (err != 0) failed = SyncedFileStep::Rename;
    }
    if (failed != SyncedFileStep::None) {
        sys.remove(tmp);
        return SyncedFileResult{failed, err};
    }
    err = sync_dir_of(path, sys);
    if (err != 0) return SyncedFileResult{SyncedFileStep::DirSync, err};
    return SyncedFileResult{};
}

inline SyncedFileResult write_synced_file(const std::string& path, const void* data, std::size_t size) {
    SyncedFileSys sys;
    return write_synced_file(path, data, size, sys);
}

} // namespace c2pool::xmr::native::rt
