// SPDX-License-Identifier: AGPL-3.0-or-later
// Definitions for the four Litecoin Core functions libmw calls whose
// upstream files (random.cpp, util/system.cpp, fs.cpp) pull in large parts
// of Core. Validation never reaches GetStrongRandBytes or GetRand: they
// serve key and blinding-factor generation only.

#include <fs.h>
#include <random.h>
#include <util/system.h>

#include <cstdio>
#include <cstdlib>
#include <sys/random.h>
#include <unistd.h>

void GetStrongRandBytes(unsigned char* buf, int num) noexcept
{
    size_t done = 0;
    while (num > 0 && done < static_cast<size_t>(num)) {
        ssize_t n = getrandom(buf + done, static_cast<size_t>(num) - done, 0);
        if (n <= 0) std::abort();
        done += static_cast<size_t>(n);
    }
}

uint64_t GetRand(uint64_t nMax) noexcept
{
    if (nMax == 0) return 0;
    // Rejection sampling over the largest multiple of nMax.
    const uint64_t limit = UINT64_MAX - UINT64_MAX % nMax;
    uint64_t r;
    do {
        GetStrongRandBytes(reinterpret_cast<unsigned char*>(&r), sizeof(r));
    } while (r >= limit);
    return r % nMax;
}

bool FileCommit(FILE* file)
{
    if (fflush(file) != 0) return false;
    return fdatasync(fileno(file)) == 0;
}

namespace fsbridge {
FILE* fopen(const fs::path& p, const char* mode)
{
    return ::fopen(p.string().c_str(), mode);
}
} // namespace fsbridge
