// Bounded ChainLock and final-commitment state on the coin P2P path.
//
// Both rules are wired inside main(), so these tests read the shipped
// main_dash.cpp source (the DASH_MAIN_SRC idiom of test_dash_shutdown_order)
// with its comments blanked, so a commented-out line does not satisfy a pin:
//   * no store of received ChainLocks is kept (they are unverified when the
//     event fires, and a store keyed by block hash grows with every distinct
//     ChainLock a peer relays);
//   * a pushed final commitment is admitted only when its quorum base block
//     is known and its DKG mining window is open or ahead, and every admitted
//     commitment prunes the closed-window ones.
// The window test and the prune themselves are KATs in
// test_dash_dkg_commitments.cpp (DashQcCacheBounds.*).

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

std::string main_code() { return strip_comments(slurp(DASH_MAIN_SRC)); }

} // namespace

TEST(DashCoinCacheBoundsWiring, NoStoreOfReceivedChainLocks)
{
    const std::string code = main_code();
    EXPECT_EQ(code.find("chainlocked_blocks"), std::string::npos)
        << "main_dash.cpp writes received ChainLocks into a store again";
}

TEST(DashCoinCacheBoundsWiring, PushedCommitmentIsGatedBeforeIngest)
{
    const std::string code = main_code();
    const size_t sub = code.find("coin_state.new_qfcommit.subscribe(");
    ASSERT_NE(sub, std::string::npos);
    const size_t ingest = code.find("qc_ingest_from(c, \"qfcommit-push\"", sub);
    ASSERT_NE(ingest, std::string::npos);
    const size_t gate = code.find("if (!qc_member_fetch_worthwhile(c))", sub);
    ASSERT_NE(gate, std::string::npos) << "the push path no longer checks the window";
    EXPECT_LT(gate, ingest) << "the window check must run before the push ingest";
    const size_t ret = code.find("return;", gate);
    ASSERT_NE(ret, std::string::npos);
    EXPECT_LT(ret, ingest) << "a refused push must return before the ingest";
}

TEST(DashCoinCacheBoundsWiring, WindowCheckUsesTheSharedPredicate)
{
    const std::string code = main_code();
    const size_t def = code.find("auto qc_member_fetch_worthwhile =");
    ASSERT_NE(def, std::string::npos);
    const size_t end = code.find("};", def);
    ASSERT_NE(end, std::string::npos);
    const size_t use = code.find("dash::coin::qc_window_open_at(", def);
    ASSERT_NE(use, std::string::npos);
    EXPECT_LT(use, end);
}

TEST(DashCoinCacheBoundsWiring, AcceptedIngestPrunesClosedWindows)
{
    const std::string code = main_code();
    const size_t def = code.find("auto qc_ingest_from =");
    ASSERT_NE(def, std::string::npos);
    const size_t next = code.find("auto qc_member_fetch_worthwhile =", def);
    ASSERT_NE(next, std::string::npos);
    const size_t prune = code.find("qc_cache->prune_closed(", def);
    ASSERT_NE(prune, std::string::npos);
    EXPECT_LT(prune, next) << "the ingest helper no longer prunes";
}
