// SPDX-License-Identifier: AGPL-3.0-or-later
// Stands in for Litecoin Core's test/util/setup_common.h: libmw's tests use
// the directory of their fixture and nothing else of it.
#pragma once

#include <chainparamsbase.h>

#include <ghc/filesystem.hpp>

#include <cstdlib>
#include <stdexcept>
#include <string>
#include <system_error>

// The directory of the fixture that runs, for the tests' free functions.
inline ghc::filesystem::path& CurrentDataDir()
{
    static ghc::filesystem::path dir;
    return dir;
}
inline const ghc::filesystem::path& GetDataDir() { return CurrentDataDir(); }

struct BasicTestingSetup {
    explicit BasicTestingSetup(const std::string&)
    {
        std::string t = (ghc::filesystem::temp_directory_path() / "mweb_core.XXXXXX").string();
        if (::mkdtemp(&t[0]) == nullptr) throw std::runtime_error("mkdtemp");
        m_dir = t;
        CurrentDataDir() = m_dir;
    }
    virtual ~BasicTestingSetup()
    {
        std::error_code ec;
        ghc::filesystem::remove_all(m_dir, ec);
    }
    const ghc::filesystem::path& GetDataDir() const { return m_dir; }

private:
    ghc::filesystem::path m_dir;
};
