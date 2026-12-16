// SPDX-License-Identifier: AGPL-3.0-or-later
// core::ensure_thread_stack_floor (core/thread_stack_floor.hpp): a process
// default below 8 MiB is raised before threads start, a larger one is kept,
// and a std::thread created afterwards really gets the raised stack.
//
// The tests set the process default themselves (2 MiB is what glibc picks on
// x86_64 when the RLIMIT_STACK soft limit is unlimited), so they do not depend
// on the limits of the shell or CI runner. Each test puts the original default
// back, because the rest of core_test runs in the same process.
#include <core/thread_stack_floor.hpp>

#include <gtest/gtest.h>

#include <cstddef>
#include <sstream>
#include <string>
#include <thread>

#if defined(__GLIBC__)
#include <pthread.h>
#endif

namespace {

constexpr std::size_t kMiB = std::size_t{1024} * 1024;

class RestoreDefaultStack {
public:
    RestoreDefaultStack() : m_saved(core::default_thread_stack_size()) {}
    ~RestoreDefaultStack()
    {
        if (m_saved != 0)
            core::set_default_thread_stack_size(m_saved);
    }
    std::size_t saved() const { return m_saved; }

private:
    std::size_t m_saved;
};

// The stack size of a std::thread started now, as glibc reports it from inside
// that thread; 0 when it cannot be read.
std::size_t stack_of_new_std_thread()
{
    std::size_t got = 0;
#if defined(__GLIBC__)
    std::thread t([&got] {
        pthread_attr_t attr;
        if (pthread_getattr_np(pthread_self(), &attr) == 0) {
            pthread_attr_getstacksize(&attr, &got);
            pthread_attr_destroy(&attr);
        }
    });
    t.join();
#endif
    return got;
}

} // namespace

TEST(ThreadStackFloor, RaisesTheTwoMiBDefaultAndNewThreadsGetIt)
{
    RestoreDefaultStack restore;
    if (restore.saved() == 0)
        GTEST_SKIP() << "the C library has no readable process default for thread stacks";
    // The situation being fixed: the process default is 2 MiB. It is read
    // from the default itself, not from a thread: glibc may hand a new thread
    // the cached stack of an exited one, which can be larger than requested.
    ASSERT_TRUE(core::set_default_thread_stack_size(2 * kMiB));
    ASSERT_EQ(core::default_thread_stack_size(), 2 * kMiB);

    std::ostringstream log;
    const core::ThreadStackFloor r = core::ensure_thread_stack_floor(core::kThreadStackFloor, log);

    EXPECT_TRUE(r.supported);
    EXPECT_FALSE(r.set_failed);
    EXPECT_EQ(r.before, 2 * kMiB);
    EXPECT_GE(r.after, 8 * kMiB);
    EXPECT_TRUE(r.raised());
    EXPECT_GE(core::default_thread_stack_size(), 8 * kMiB);
    EXPECT_GE(stack_of_new_std_thread(), 8 * kMiB);
    EXPECT_EQ(log.str(),
              "[init] thread stack: default for new threads raised from 2048 KiB to 8192 KiB"
              " (the RLIMIT_STACK soft limit is unlimited or below 8192 KiB)\n");
}

TEST(ThreadStackFloor, NeverLowersALargerDefault)
{
    RestoreDefaultStack restore;
    if (restore.saved() == 0)
        GTEST_SKIP() << "the C library has no readable process default for thread stacks";
    ASSERT_TRUE(core::set_default_thread_stack_size(16 * kMiB));

    std::ostringstream log;
    const core::ThreadStackFloor r = core::ensure_thread_stack_floor(core::kThreadStackFloor, log);

    EXPECT_TRUE(r.supported);
    EXPECT_FALSE(r.raised());
    EXPECT_FALSE(r.set_failed);
    EXPECT_EQ(r.before, 16 * kMiB);
    EXPECT_EQ(r.after, 16 * kMiB);
    EXPECT_EQ(core::default_thread_stack_size(), 16 * kMiB);
    EXPECT_GE(stack_of_new_std_thread(), 16 * kMiB);
    EXPECT_TRUE(log.str().empty());
}

TEST(ThreadStackFloor, ADefaultAtTheFloorIsKeptAndNothingIsLogged)
{
    RestoreDefaultStack restore;
    if (restore.saved() == 0)
        GTEST_SKIP() << "the C library has no readable process default for thread stacks";
    ASSERT_TRUE(core::set_default_thread_stack_size(8 * kMiB));

    std::ostringstream log;
    const core::ThreadStackFloor r = core::ensure_thread_stack_floor(core::kThreadStackFloor, log);

    EXPECT_TRUE(r.supported);
    EXPECT_FALSE(r.raised());
    EXPECT_EQ(r.before, 8 * kMiB);
    EXPECT_EQ(r.after, 8 * kMiB);
    EXPECT_TRUE(log.str().empty());
}
