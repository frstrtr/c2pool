// #1046: a daemonless (coin-p2p) c2pool-dash announces each new synced coin
// tip to its pool peers as `bestblock`, as canonical p2pool does
// (node.py:137-140) and as the dashd arm of main_dash.cpp already does.
//
// The announcement is wired inside main(), so these tests read the shipped
// main_dash.cpp source (the DASH_MAIN_SRC idiom of test_dash_shutdown_order)
// and pin where the send sits. Every pin matches code with its comments
// blanked, so a commented-out line does not satisfy it. The rule itself
// (which header, synced tips only) is tested on a real HeaderChain in
// test_dash_header_chain.cpp (DashBestblockAnnounce.*).

#include <gtest/gtest.h>

#include <cctype>
#include <fstream>
#include <sstream>
#include <string>

#ifndef DASH_MAIN_SRC
#error "DASH_MAIN_SRC must be defined by CMake to src/c2pool/main_dash.cpp"
#endif

namespace {

std::string slurp(const char* path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss; ss << in.rdbuf();
    return ss.str();
}

// Is the quote at `q` a digit separator (905'100u), not the start of a char
// literal ('a', u8'a')? It is when the token it sits in starts with a digit.
bool digit_separator(const std::string& s, size_t q)
{
    size_t j = q;
    while (j > 0) {
        const unsigned char p = static_cast<unsigned char>(s[j - 1]);
        if (!std::isalnum(p) && p != '_' && p != '\'')
            break;
        --j;
    }
    return j < q && std::isdigit(static_cast<unsigned char>(s[j]));
}

// Every comment replaced with spaces, byte offsets and line breaks kept. The
// stripper of test_dash_work_source_ownership.cpp, plus digit separators:
// main_dash.cpp holds 905'100u, whose lone quote would otherwise open a char
// literal that runs on to the next quote in the file.
std::string strip_comments(const std::string& s)
{
    std::string out = s;
    enum { kCode, kLine, kBlock, kStr, kChr } st = kCode;
    for (size_t i = 0; i < out.size(); ++i) {
        const char c = out[i];
        const char n = (i + 1 < out.size()) ? out[i + 1] : '\0';
        switch (st) {
        case kCode:
            if (c == '/' && n == '/') { st = kLine;  out[i] = ' '; out[i + 1] = ' '; ++i; }
            else if (c == '/' && n == '*') { st = kBlock; out[i] = ' '; out[i + 1] = ' '; ++i; }
            else if (c == '"')  st = kStr;
            else if (c == '\'' && !digit_separator(out, i)) st = kChr;
            break;
        case kLine:
            if (c == '\n') st = kCode; else out[i] = ' ';
            break;
        case kBlock:
            if (c == '*' && n == '/') { out[i] = ' '; out[i + 1] = ' '; ++i; st = kCode; }
            else if (c != '\n') out[i] = ' ';
            break;
        case kStr:
            if (c == '\\') ++i; else if (c == '"') st = kCode;
            break;
        case kChr:
            if (c == '\\') ++i; else if (c == '\'') st = kCode;
            break;
        }
    }
    return out;
}

// Does the block opened by the first '{' at or after `guard` still stand open
// at `pos`? Brace depth over comment-blanked code.
bool block_open_at(const std::string& code, size_t guard, size_t pos)
{
    const auto open = code.find('{', guard);
    if (open == std::string::npos || open >= pos)
        return false;
    int depth = 0;
    for (size_t i = open; i < pos; ++i) {
        if (code[i] == '{')
            ++depth;
        else if (code[i] == '}' && --depth == 0)
            return false;
    }
    return true;
}

// The code of the coin header chain's tip-change callback, comments blanked:
// from the start of the on_header_tip body (the callback HeaderChain runs
// through the set_on_tip_changed wrapper) to the C-2 reorg block that follows
// the tip-advance step inside it. strip_comments keeps byte offsets, so the
// end is found by its comment in the raw text.
std::string tip_callback_head(const std::string& raw, const std::string& code)
{
    const auto at = code.find(
        "on_header_tip = std::make_shared<dash::coin::HeaderChain::TipChangedCallback>(");
    EXPECT_NE(at, std::string::npos) << "the coin-p2p tip callback body is not on_header_tip";
    if (at == std::string::npos)
        return {};
    const auto end = raw.find("// C-2 reorg wiring", at);
    EXPECT_NE(end, std::string::npos) << "the tip callback lost its reorg block";
    if (end == std::string::npos)
        return {};
    return code.substr(at, end - at);
}

// The comment-blanked wrapper HeaderChain calls on a tip change, from the
// set_on_tip_changed call to the end of that statement.
std::string tip_callback_wrapper(const std::string& code)
{
    const auto at = code.find("header_chain->set_on_tip_changed(");
    EXPECT_NE(at, std::string::npos) << "the coin-p2p tip callback is not wired";
    if (at == std::string::npos)
        return {};
    const auto end = code.find("\n            });", at);
    EXPECT_NE(end, std::string::npos);
    if (end == std::string::npos)
        return {};
    return code.substr(at, end - at);
}

} // namespace

// The coin-p2p tip callback sends the new tip header to the pool peers.
TEST(DashBestblockWiring, CoinP2pTipChangeAnnouncesBestblock)
{
    const std::string raw = slurp(DASH_MAIN_SRC);
    const std::string cb = tip_callback_head(raw, strip_comments(raw));
    ASSERT_FALSE(cb.empty());

    const auto pick = cb.find("dash::coin::bestblock_to_announce(*hc, new_tip)");
    ASSERT_NE(pick, std::string::npos)
        << "the tip callback must pick the header with bestblock_to_announce";
    const auto send = cb.find("p2p_node.broadcast_bestblock(", pick);
    ASSERT_NE(send, std::string::npos)
        << "the picked header must be broadcast to the pool peers";

    // broadcast_bestblock reads the IO-owned peer map: the send is posted to
    // ioc, not made on the header-ingest caller's thread.
    const auto post = cb.find("boost::asio::post(ioc", pick);
    ASSERT_NE(post, std::string::npos);
    EXPECT_LT(post, send) << "broadcast_bestblock must run inside the ioc post";

    // The header chain's tip-changed callback runs that body.
    const std::string wrapper = tip_callback_wrapper(strip_comments(raw));
    ASSERT_FALSE(wrapper.empty());
    EXPECT_NE(wrapper.find("cb = on_header_tip"), std::string::npos);
    EXPECT_NE(wrapper.find("(*cb)("), std::string::npos)
        << "set_on_tip_changed must forward each tip change to on_header_tip";
}

// The two arms never both announce: the header chain (and with it the tip
// callback) exists only on the coin-p2p arm, and the dashd arm's announcement
// stays behind !coin_p2p.
TEST(DashBestblockWiring, OnlyOneArmAnnounces)
{
    const std::string src = strip_comments(slurp(DASH_MAIN_SRC));
    constexpr auto npos = std::string::npos;

    // The coin-p2p block that builds the header chain is the first
    // `if (coin_p2p) {` after the head-score oracle's declaration. Anchored
    // there, an earlier coin_p2p guard in main_dash.cpp cannot stand in.
    const auto oracle = src.find("} block_bits_oracle;");
    ASSERT_NE(oracle, npos);
    ASSERT_EQ(src.find("} block_bits_oracle;", oracle + 1), npos) << "the anchor is unique";
    const auto arm = src.find("if (coin_p2p) {", oracle);
    ASSERT_NE(arm, npos);

    const auto made = src.find("header_chain = std::make_unique<dash::coin::HeaderChain>(");
    ASSERT_NE(made, npos);
    const std::string ctor = "std::make_unique<dash::coin::HeaderChain>(";
    EXPECT_EQ(src.find(ctor, src.find(ctor) + 1), npos)
        << "the coin header chain has one construction site";
    ASSERT_LT(arm, made)
        << "the coin header chain must be built on the coin-p2p arm only";
    EXPECT_TRUE(block_open_at(src, arm, made))
        << "the coin header chain must be built inside that coin-p2p block";

    const auto dashd_announce = src.find("std::function<void(const std::string&)> announce_bestblock");
    ASSERT_NE(dashd_announce, npos);
    const auto dashd_arm = src.rfind("if (!coin_p2p && rpc && stratum_server) {", dashd_announce);
    ASSERT_NE(dashd_arm, npos)
        << "the dashd arm's bestblock announcement must stay behind !coin_p2p";
    EXPECT_TRUE(block_open_at(src, dashd_arm, dashd_announce))
        << "the dashd arm's bestblock announcement must sit inside that block";
}
