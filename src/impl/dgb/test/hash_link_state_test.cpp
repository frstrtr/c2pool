// check_hash_link: the hash_link state is the 32-byte SHA256 mid-state
// (pack.FixedStrType(32) in p2pool data.py hash_link_type). A state of any
// other size is refused before it is read.

#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_types.hpp>

#include <btclibs/crypto/sha256.h>
#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> bytes(size_t n, unsigned char seed)
{
    std::vector<unsigned char> v(n);
    for (size_t i = 0; i < n; ++i)
        v[i] = static_cast<unsigned char>(seed + i * 7);
    return v;
}

uint256 double_sha256(const std::vector<unsigned char>& data)
{
    unsigned char a[CSHA256::OUTPUT_SIZE];
    unsigned char b[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(a);
    CSHA256().Write(a, sizeof(a)).Finalize(b);
    uint256 out;
    std::memcpy(out.data(), b, 32);
    return out;
}

template <typename HashLinkT>
std::string refusal(const HashLinkT& link, const std::vector<unsigned char>& data,
                    const std::vector<unsigned char>& const_ending)
{
    try {
        dgb::check_hash_link(link, data, const_ending);
    } catch (const std::runtime_error& e) {
        return e.what();
    }
    return {};
}

// 130-byte prefix: two full SHA256 blocks and 2 buffered bytes, which the
// 4-byte const ending covers (V35 extra_data is empty).
struct Fixture {
    std::vector<unsigned char> prefix = bytes(130, 0x11);
    std::vector<unsigned char> const_ending = std::vector<unsigned char>(prefix.end() - 4, prefix.end());
    std::vector<unsigned char> data = bytes(41, 0x5a);
    std::vector<unsigned char> whole() const
    {
        std::vector<unsigned char> w = prefix;
        w.insert(w.end(), data.begin(), data.end());
        return w;
    }
};

} // namespace

TEST(DgbHashLinkState, A32ByteStateResumesToTheCoinbaseHash)
{
    Fixture f;
    const auto v35 = dgb::prefix_to_hash_link_v35(f.prefix, f.const_ending);
    ASSERT_EQ(v35.m_state.m_data.size(), 32u);
    EXPECT_EQ(dgb::check_hash_link(v35, f.data, f.const_ending), double_sha256(f.whole()));

    const auto v36 = dgb::prefix_to_hash_link(f.prefix, f.const_ending);
    ASSERT_EQ(v36.m_state.m_data.size(), 32u);
    EXPECT_EQ(dgb::check_hash_link(v36, f.data, f.const_ending), double_sha256(f.whole()));
}

TEST(DgbHashLinkState, AV35StateOfAnotherSizeIsRefused)
{
    Fixture f;
    const auto good = dgb::prefix_to_hash_link_v35(f.prefix, f.const_ending);
    for (size_t size : {size_t(0), size_t(1), size_t(31), size_t(33), size_t(64)}) {
        SCOPED_TRACE(size);
        dgb::HashLinkType link = good;
        link.m_state.m_data.assign(size, 0x42);
        EXPECT_EQ(refusal(link, f.data, f.const_ending), "check_hash_link: state is not 32 bytes");
    }
}

TEST(DgbHashLinkState, AV36StateOfAnotherSizeIsRefused)
{
    Fixture f;
    const auto good = dgb::prefix_to_hash_link(f.prefix, f.const_ending);
    for (size_t size : {size_t(0), size_t(31), size_t(33)}) {
        SCOPED_TRACE(size);
        dgb::V36HashLinkType link = good;
        link.m_state.m_data.assign(size, 0x42);
        EXPECT_EQ(refusal(link, f.data, f.const_ending), "check_hash_link: state is not 32 bytes");
    }
}

TEST(DgbHashLinkState, ADefaultConstructedStateIsRefused)
{
    Fixture f;
    dgb::HashLinkType link;
    link.m_length = 130;
    ASSERT_TRUE(link.m_state.m_data.empty());
    EXPECT_EQ(refusal(link, f.data, f.const_ending), "check_hash_link: state is not 32 bytes");
}
