// SPDX-License-Identifier: AGPL-3.0-or-later
// libmw's own tests of the parts the MWEB state stands on (its tree, its
// leafset, its coins view, its blocks), unmodified, over the state's
// database adapter and LevelDB store (mweb_core_shim/). They are Boost.Test
// suites; this file is their runner.
#define BOOST_TEST_NO_MAIN
#define BOOST_TEST_ALTERNATIVE_INIT_API
#include <boost/test/included/unit_test.hpp>

#include <chainparamsbase.h>

#include <gtest/gtest.h>

const std::string CBaseChainParams::MAIN = "main";

namespace {

struct CountCases : boost::unit_test::test_observer {
    int failed = 0, passed = 0;
    void test_unit_finish(const boost::unit_test::test_unit& unit, unsigned long) override
    {
        if (unit.p_type != boost::unit_test::TUT_CASE) return;
        const bool ok = boost::unit_test::results_collector.results(unit.p_id).passed();
        ++(ok ? passed : failed);
    }
    int priority() override { return 100; }   // after the results are in
};

TEST(MwebCoreTests, LibmwsOwnTestsPassOnThisStore)
{
    CountCases count;
    const char* args[] = {"mweb_core_tests", "--catch_system_errors=no", "--color_output=no", "--report_level=short"};
    static CountCases* observer;
    observer = &count;
    const int rc = boost::unit_test::unit_test_main(
        +[]() -> bool {
            boost::unit_test::framework::register_observer(*observer);
            return true;
        },
        4, const_cast<char**>(args));
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(count.failed, 0);
    EXPECT_EQ(count.passed, MWEB_CORE_TEST_CASES);
}

} // namespace
