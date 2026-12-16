// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::resolve_static_file (core/static_file_path.hpp), the one resolver for
// static files under --dashboard-dir:
// - a regular file below the dashboard directory is served, nested or not,
//   also when the directory itself is named through a symlink;
// - the resolved path must lie below the resolved directory, compared by
//   path components: a symlink inside the directory that resolves to a
//   directory beside it or to any file outside it is not served;
// - a target with "..", "//", '\' or NUL, or without a leading '/', is not
//   served; neither is a directory, the dashboard directory itself, or a
//   missing file;
// - a real WebServer answers 200 for served files and 404 for the rest;
// - HttpSession resolves static files only through this helper.
#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <core/static_file_path.hpp>
#include <core/web_server.hpp>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for the source-wiring KAT"
#endif

namespace {

namespace fs    = std::filesystem;
namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = boost::asio::ip::tcp;

void write_file(const fs::path& p, const std::string& text)
{
    std::ofstream f(p, std::ios::binary);
    f << text;
}

std::string slurp(const fs::path& p)
{
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// <tmp>/c2pool-static-<n>/ holding:
//   web/dashboard.html, web/sub/x.txt, web/sub/inner.txt
//   web-x/secret.txt          (a directory beside web/)
//   outside.txt
struct Tree {
    fs::path root, web, web_x, outside;
    bool symlinks = false;

    Tree()
    {
        const auto tmp = fs::temp_directory_path();
        for (int i = 0; i < 1000; ++i) {
            fs::path p = tmp / ("c2pool-static-" + std::to_string(std::rand()));
            std::error_code ec;
            if (fs::create_directory(p, ec)) { root = p; break; }
        }
        web = root / "web";
        web_x = root / "web-x";
        outside = root / "outside.txt";
        fs::create_directories(web / "sub");
        fs::create_directories(web_x);
        write_file(web / "dashboard.html", "<html>dash</html>");
        write_file(web / "sub" / "x.txt", "x");
        write_file(web / "sub" / "inner.txt", "inner");
        write_file(web_x / "secret.txt", "beside");
        write_file(outside, "outside");

        std::error_code ec;
        fs::create_directory_symlink(web_x, web / "to_beside", ec);
        if (!ec) fs::create_symlink(outside, web / "to_outside.txt", ec);
        if (!ec) fs::create_symlink(web / "sub" / "inner.txt", web / "to_inner.txt", ec);
        if (!ec) fs::create_directory_symlink(web, root / "web_link", ec);
        symlinks = !ec;
    }
    ~Tree()
    {
        std::error_code ec;
        if (!root.empty()) fs::remove_all(root, ec);
    }
};

bool served(const fs::path& dir, const std::string& target)
{
    return core::resolve_static_file(dir, target).has_value();
}

http::response<http::string_body> fetch(uint16_t port, const std::string& target)
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    return res;
}

}  // namespace

TEST(StaticFilePath, ServesRegularFilesBelowTheDashboardDirectory)
{
    Tree t;
    const auto top = core::resolve_static_file(t.web, "/dashboard.html");
    ASSERT_TRUE(top.has_value());
    EXPECT_EQ(*top, fs::canonical(t.web / "dashboard.html"));
    const auto nested = core::resolve_static_file(t.web, "/sub/x.txt");
    ASSERT_TRUE(nested.has_value());
    EXPECT_EQ(*nested, fs::canonical(t.web / "sub" / "x.txt"));
    if (!t.symlinks)
        GTEST_SKIP() << "symlinks unavailable here";
    // The directory named through a symlink; a symlink to a file inside.
    EXPECT_TRUE(served(t.root / "web_link", "/sub/x.txt"));
    EXPECT_TRUE(served(t.web, "/to_inner.txt"));
}

TEST(StaticFilePath, ResolvedPathMustBeBelowTheDirectoryByComponents)
{
    Tree t;
    if (!t.symlinks)
        GTEST_SKIP() << "symlinks unavailable here";
    // web/to_beside -> web-x, a directory beside web/: not below it.
    ASSERT_TRUE(fs::exists(t.web / "to_beside" / "secret.txt"));
    EXPECT_FALSE(served(t.web, "/to_beside/secret.txt"));
    EXPECT_FALSE(served(t.web, "/to_outside.txt"));
    EXPECT_FALSE(served(t.root / "web_link", "/to_beside/secret.txt"));
}

TEST(StaticFilePath, TargetsWithDotDotDoubleSlashBackslashOrNulAreNotServed)
{
    Tree t;
    // Refused by their form, before any lookup.
    EXPECT_FALSE(served(t.web, "/sub/../dashboard.html"));
    EXPECT_FALSE(served(t.web, "/sub//x.txt"));
    EXPECT_FALSE(served(t.web, "//dashboard.html"));
    EXPECT_FALSE(served(t.web, "/sub\\x.txt"));
    EXPECT_FALSE(served(t.web, std::string("/dashboard.html\0", 16)));
    EXPECT_FALSE(served(t.web, "/../outside.txt"));
    EXPECT_FALSE(served(t.web, "dashboard.html"));
    EXPECT_FALSE(served(t.web, ""));
}

TEST(StaticFilePath, DirectoriesTheBaseAndMissingFilesAreNotServed)
{
    Tree t;
    EXPECT_FALSE(served(t.web, "/"));
    EXPECT_FALSE(served(t.web, "/sub"));
    EXPECT_FALSE(served(t.web, "/sub/"));
    EXPECT_FALSE(served(t.web, "/missing.html"));
    EXPECT_FALSE(served(t.root / "no-such-dir", "/dashboard.html"));
}

TEST(StaticFilePath, WebServerAnswers200OnlyForResolvedFiles)
{
    Tree t;
    net::io_context ioc;
    auto ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, false);
    ws->set_stratum_port(0);
    ws->get_mining_interface()->set_dashboard_always_ready(true);
    ws->set_dashboard_dir(t.web.string());
    ws->start();
    const uint16_t port = ws->bound_port();

    const auto ok = fetch(port, "/sub/x.txt");
    EXPECT_EQ(ok.result_int(), 200);
    EXPECT_EQ(ok.body(), "x");
    EXPECT_EQ(fetch(port, "/dashboard.html").result_int(), 200);
    EXPECT_EQ(fetch(port, "/sub/../dashboard.html").result_int(), 404);
    EXPECT_EQ(fetch(port, "/sub//x.txt").result_int(), 404);
    EXPECT_EQ(fetch(port, "/../outside.txt").result_int(), 404);
    if (t.symlinks) {
        EXPECT_EQ(fetch(port, "/to_beside/secret.txt").result_int(), 404);
        EXPECT_EQ(fetch(port, "/to_outside.txt").result_int(), 404);
    }
    ws->stop();
}

TEST(StaticFilePath, HttpSessionResolvesStaticFilesOnlyThroughTheHelper)
{
    const std::string s = slurp(fs::path(C2POOL_SRC_ROOT) / "core" / "http_session.cpp");
    ASSERT_FALSE(s.empty());
    const auto first = s.find("core::resolve_static_file(");
    EXPECT_NE(first, std::string::npos);
    EXPECT_EQ(s.find("core::resolve_static_file(", first + 1), std::string::npos);
    EXPECT_EQ(s.find("std::filesystem::canonical("), std::string::npos);
    EXPECT_EQ(s.find("weakly_canonical("), std::string::npos);
}
