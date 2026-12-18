// SPDX-License-Identifier: AGPL-3.0-or-later
// What the tests of the MWEB state share: directories, files of libmw,
// parameters and one chain that they only read.
#pragma once

#include "mweb_state_chain.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace mweb_state_test {

namespace fs = std::filesystem;

const int32_t kPin = 100;

class TempDir
{
public:
    TempDir()
    {
        std::string t = (fs::temp_directory_path() / "mweb_state.XXXXXX").string();
        if (::mkdtemp(&t[0]) == nullptr) throw std::runtime_error("mkdtemp");
        m_path = t;
    }
    ~TempDir()
    {
        std::error_code ec;
        fs::remove_all(m_path, ec);
    }
    std::string sub(const std::string& name) const { return m_path + "/" + name; }

private:
    std::string m_path;
};

inline native::StateParams params(uint32_t undo_depth = 288)
{
    native::StateParams p;
    p.pin = static_cast<uint32_t>(kPin);
    p.undo_depth = undo_depth;
    return p;
}

inline void copy_dir(const std::string& from, const std::string& to)
{
    fs::remove_all(to);
    fs::copy(from, to, fs::copy_options::recursive);
}

inline std::string file_of(const std::string& dir, char kind, uint32_t index)
{
    char name[32];
    std::snprintf(name, sizeof name, "%s%06u.dat", kind == 'l' ? "leaf" : kind == 'p' ? "prun" : "O", index);
    return dir + "/" + name;
}

// libmw's files that a flush wrote: their numbers start at 1.
inline int flushed_files(const std::string& dir)
{
    int n = 0;
    for (const auto& f : fs::directory_iterator(dir)) {
        const std::string name = f.path().filename().string();
        n += f.path().extension() == ".dat" && name.find("000000") == std::string::npos;
    }
    return n;
}

inline std::vector<uint8_t> read_file(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    EXPECT_TRUE(f.good()) << path;
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
inline void write_file(const std::string& path, const std::vector<uint8_t>& bytes)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
// In place: the state keeps its mapping of the file.
inline void patch_file(const std::string& path, size_t at, const std::vector<uint8_t>& bytes)
{
    std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
    f.seekp(static_cast<std::streamoff>(at));
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    ASSERT_TRUE(f.good());
}

// One chain for the tests that only read it: 40 blocks with an extension
// block each.
inline const Chain& shared_chain()
{
    static TempDir dir;
    static const Chain* const chain = [] {
        Chain* c = new Chain(kPin, dir.sub("chain"));
        c->grow(40);
        return c;
    }();
    return *chain;
}
const int32_t kTop = kPin + 39;

} // namespace mweb_state_test
