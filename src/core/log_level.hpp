// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The global severity filter in force (core::log::Logger::init and
// set_severity_level set it): trace before any is set, nothing filtered.
// Lets a caller that changes the filter put the previous one back.

#include <boost/log/trivial.hpp>

namespace core {
namespace log {

boost::log::trivial::severity_level severity_level();

}  // namespace log
}  // namespace core
