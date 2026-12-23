// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Test helper: every log record written while a LogRecordCapture lives, one
// string per record (the record's message, unformatted otherwise). The
// global severity filter is set to trace while it lives and restored after.

#include <core/log.hpp>
#include <core/log_level.hpp>

#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/basic_sink_backend.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/trivial.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <mutex>
#include <string>
#include <vector>

namespace core::test {

class LogRecordCapture {
public:
    LogRecordCapture()
        : saved_(core::log::severity_level()),
          backend_(boost::make_shared<Backend>()), sink_(boost::make_shared<Sink>(backend_))
    {
        core::log::Logger::set_severity_level(boost::log::trivial::trace);
        sink_->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink_);
    }
    ~LogRecordCapture()
    {
        boost::log::core::get()->remove_sink(sink_);
        core::log::Logger::set_severity_level(saved_);
    }
    LogRecordCapture(const LogRecordCapture&) = delete;
    LogRecordCapture& operator=(const LogRecordCapture&) = delete;

    std::vector<std::string> records() const
    {
        std::lock_guard<std::mutex> l(backend_->mu);
        return backend_->records;
    }
    /// The records written with LOG_WARNING.
    std::vector<std::string> warnings() const
    {
        std::lock_guard<std::mutex> l(backend_->mu);
        return backend_->warnings;
    }

private:
    struct Backend
        : boost::log::sinks::basic_formatted_sink_backend<char, boost::log::sinks::synchronized_feeding> {
        void consume(const boost::log::record_view& r, const string_type& s)
        {
            const auto level = r[boost::log::trivial::severity];
            std::lock_guard<std::mutex> l(mu);
            records.push_back(s);
            if (level && *level == boost::log::trivial::warning)
                warnings.push_back(s);
        }
        mutable std::mutex mu;
        std::vector<std::string> records, warnings;
    };
    using Sink = boost::log::sinks::synchronous_sink<Backend>;
    boost::log::trivial::severity_level saved_;
    boost::shared_ptr<Backend> backend_;
    boost::shared_ptr<Sink> sink_;
};

}  // namespace core::test
