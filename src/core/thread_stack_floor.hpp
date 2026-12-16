// SPDX-License-Identifier: AGPL-3.0-or-later
// src/core/thread_stack_floor.hpp
//
// core::ensure_thread_stack_floor(): give every thread the node creates a
// stack of at least 8 MiB, whatever RLIMIT_STACK the process inherited. Call it
// as the first statement of a node binary's main(), before any thread starts.
//
// glibc sizes the stack of a new thread from the RLIMIT_STACK soft limit
// that was in effect when the process started. When that soft limit is
// unlimited, glibc uses its architecture default instead, which is 2 MiB on
// x86_64. A systemd unit with a single-value LimitSTACK=infinity sets both
// the soft and the hard limit to unlimited, so every std::thread, asio pool
// thread and worker thread then runs on 2 MiB instead of the usual 8 MiB.
// std::thread cannot take a stack size, so this helper changes the process
// default (pthread_setattr_default_np) once, before any thread exists.
//
// Rules:
//   1. a default below the floor is raised to the floor;
//   2. a default at or above the floor is left as it is (never lowered);
//   3. one line is logged when the default is raised, and one when raising it
//      fails; nothing is logged when the default already meets the floor;
//   4. on a C library without the glibc default-attribute calls the helper
//      does nothing and reports supported = false.
// The main thread's stack is not affected (the kernel sizes it).
#ifndef C2POOL_CORE_THREAD_STACK_FLOOR_HPP
#define C2POOL_CORE_THREAD_STACK_FLOOR_HPP

#include <cstddef>
#include <iostream>
#include <ostream>

#if defined(__GLIBC__)
#include <pthread.h>
#endif

namespace core {

inline constexpr std::size_t kThreadStackFloor = std::size_t{8} * 1024 * 1024;

struct ThreadStackFloor {
    bool supported = false;   // the C library lets the process default be read and set
    std::size_t before = 0;   // default stack size of new threads before the call, in bytes
    std::size_t after = 0;    // the same after the call
    bool set_failed = false;  // the default was below the floor and could not be raised
    bool raised() const { return supported && after > before; }
};

// The process default stack size of new threads, in bytes; 0 when it cannot be read.
inline std::size_t default_thread_stack_size()
{
#if defined(__GLIBC__)
    pthread_attr_t attr;
    if (pthread_getattr_default_np(&attr) != 0)
        return 0;
    std::size_t size = 0;
    if (pthread_attr_getstacksize(&attr, &size) != 0)
        size = 0;
    pthread_attr_destroy(&attr);
    return size;
#else
    return 0;
#endif
}

// Sets the process default stack size of new threads to `size` bytes, lower or
// higher. The helper below only ever raises it; tests use this to reproduce
// the 2 MiB default and to put the original one back.
inline bool set_default_thread_stack_size(std::size_t size)
{
#if defined(__GLIBC__)
    pthread_attr_t attr;
    if (pthread_getattr_default_np(&attr) != 0)
        return false;
    bool ok = pthread_attr_setstacksize(&attr, size) == 0
              && pthread_setattr_default_np(&attr) == 0;
    pthread_attr_destroy(&attr);
    return ok;
#else
    (void)size;
    return false;
#endif
}

inline ThreadStackFloor ensure_thread_stack_floor(std::size_t floor = kThreadStackFloor,
                                                  std::ostream& log = std::clog)
{
    ThreadStackFloor r;
    r.before = default_thread_stack_size();
    if (r.before == 0)
        return r;
    r.supported = true;
    r.after = r.before;
    if (r.before >= floor)
        return r;
    if (set_default_thread_stack_size(floor))
        r.after = default_thread_stack_size();
    if (r.after < floor) {
        r.set_failed = true;
        log << "[init] ERROR thread stack: could not raise the default for new threads from "
            << r.before / 1024 << " KiB to " << floor / 1024 << " KiB\n";
    } else {
        log << "[init] thread stack: default for new threads raised from " << r.before / 1024
            << " KiB to " << r.after / 1024
            << " KiB (the RLIMIT_STACK soft limit is unlimited or below "
            << floor / 1024 << " KiB)\n";
    }
    log.flush();
    return r;
}

} // namespace core

#endif // C2POOL_CORE_THREAD_STACK_FLOOR_HPP
