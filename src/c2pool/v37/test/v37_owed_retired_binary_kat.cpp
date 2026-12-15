// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/test/v37_owed_retired_binary_kat.cpp
// The retired BTC-family v37 binaries, run as built. Arguments: the path of
// c2pool-v37-btc, then the path of c2pool-v37-btc-dash. Each run gets its own
// scratch directory as cwd and HOME.
//   refused   every start each binary accepted before (the default start,
//             --selftest, --mock-smoke; the default live start and every input
//             of the btc-dash parser, alone and all at once) and --version:
//             exit 11, stderr exactly "REFUSED: <text>\n", stdout empty, no
//             file created, the process ends on its own
//   help      --help alone: exit 0, stdout exactly the help text, stderr empty
// ---------------------------------------------------------------------------
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "c2pool/v37/v37_owed_retired.hpp"

namespace {

namespace fs = std::filesystem;
namespace ret = ::c2pool::v37n::owed_retired;

int g_pass = 0, g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) { ++g_pass; return; }
    ++g_fail;
    std::printf("  FAIL: %s\n", what.c_str());
}

std::string join(const std::vector<std::string>& v) {
    std::string s;
    for (const auto& x : v) s += (s.empty() ? "" : " ") + (x.empty() ? std::string("''") : x);
    return s.empty() ? std::string("(no argument)") : s;
}

struct Run {
    int         rc = -1;          // exit status, or 128 + signal
    bool        timed_out = false;
    std::string out, err;
    std::size_t files = 0;        // entries created under the scratch cwd/HOME
    std::string setup_error;
};

// The per-run bound is the one v37_xmr_cli_strict_kat uses for its daemon runs.
constexpr int kRunTimeoutMs = 5000;

Run run(const std::string& bin, const std::vector<std::string>& args) {
    Run r;
    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec);
    if (ec) { r.setup_error = "no temp directory"; return r; }
    std::string tmpl = (base / "v37-owed-retired-kat.XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (::mkdtemp(buf.data()) == nullptr) { r.setup_error = "mkdtemp failed"; return r; }
    const std::string home = buf.data();

    int po[2], pe[2];
    if (::pipe(po) != 0) { r.setup_error = "pipe failed"; return r; }
    if (::pipe(pe) != 0) { ::close(po[0]); ::close(po[1]); r.setup_error = "pipe failed"; return r; }
    const auto t0 = std::chrono::steady_clock::now();
    const pid_t pid = ::fork();
    if (pid < 0) { r.setup_error = "fork failed"; return r; }
    if (pid == 0) {
        ::setpgid(0, 0);
        ::dup2(po[1], 1);
        ::dup2(pe[1], 2);
        ::close(po[0]); ::close(po[1]); ::close(pe[0]); ::close(pe[1]);
        if (::chdir(home.c_str()) != 0) ::_exit(126);
        ::setenv("HOME", home.c_str(), 1);
        std::vector<char*> av;
        av.push_back(const_cast<char*>(bin.c_str()));
        for (const auto& a : args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr);
        ::execv(bin.c_str(), av.data());
        ::_exit(127);
    }
    ::close(po[1]);
    ::close(pe[1]);
    int status = 0;
    bool exited = false, eof_o = false, eof_e = false;
    for (;;) {
        const auto el = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count();
        if (el >= kRunTimeoutMs) break;
        if (!eof_o || !eof_e) {
            struct pollfd p[2] = {{po[0], POLLIN, 0}, {pe[0], POLLIN, 0}};
            if (::poll(p, 2, 20) > 0) {
                for (int i = 0; i < 2; ++i) {
                    if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                    if (i == 0 ? eof_o : eof_e) continue;
                    char b[4096];
                    const ssize_t n = ::read(p[i].fd, b, sizeof b);
                    std::string& dst = (i == 0) ? r.out : r.err;
                    if (n > 0) { if (dst.size() < (1u << 20)) dst.append(b, static_cast<std::size_t>(n)); }
                    else (i == 0 ? eof_o : eof_e) = true;
                }
            }
        } else {
            ::usleep(5000);
        }
        if (!exited && ::waitpid(pid, &status, WNOHANG) == pid) exited = true;
        if (exited && eof_o && eof_e) break;
    }
    if (!exited) {
        r.timed_out = true;
        ::kill(-pid, SIGKILL);   // its own process group only
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
    }
    ::close(po[0]);
    ::close(pe[0]);
    r.rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    for (auto it = fs::recursive_directory_iterator(home, ec); !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
        ++r.files;
    fs::remove_all(home, ec);
    return r;
}

void expect_refused(const std::string& name, const std::string& bin, const std::vector<std::string>& args) {
    const Run r = run(bin, args);
    const std::string what = name + " " + join(args);
    check(r.setup_error.empty(), what + ": harness setup (" + r.setup_error + ")");
    check(!r.timed_out, what + ": ends on its own");
    check(r.rc == ret::kRefusedExit, what + ": exit " + std::to_string(ret::kRefusedExit) + " (got " + std::to_string(r.rc) + ")");
    check(r.err == ret::refusal_line(std::string(ret::kRetiredText)), what + ": stderr is exactly the refusal line (got \"" + r.err + "\")");
    check(r.out.empty(), what + ": stdout is empty");
    check(r.files == 0, what + ": creates no file");
}

void expect_help(const std::string& name, const std::string& bin) {
    const Run r = run(bin, {"--help"});
    const std::string what = name + " --help";
    check(r.setup_error.empty(), what + ": harness setup (" + r.setup_error + ")");
    check(!r.timed_out, what + ": ends on its own");
    check(r.rc == 0, what + ": exit 0 (got " + std::to_string(r.rc) + ")");
    check(r.out == ret::help_text(name), what + ": stdout is exactly the help text");
    check(r.err.empty(), what + ": stderr is empty");
    check(r.files == 0, what + ": creates no file");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::printf("usage: v37_owed_retired_binary_kat <c2pool-v37-btc> <c2pool-v37-btc-dash>\n");
        return 2;
    }
    const std::string btc = argv[1], dash = argv[2];

    // c2pool-v37-btc: every start it accepted before.
    for (const std::vector<std::string>& a : std::vector<std::vector<std::string>>{
             {}, {"--selftest"}, {"--mock-smoke"}, {"--selftest", "--help"}, {"--version"}})
        expect_refused("c2pool-v37-btc", btc, a);
    expect_help("c2pool-v37-btc", btc);

    // c2pool-v37-btc-dash: the default live start and every input its parser
    // accepted, each alone, then all at once.
    const std::vector<std::vector<std::string>> inputs = {
        {"--network", "regtest"},           {"--network", "devnet"},
        {"--network", "testnet"},           {"--network", "mainnet"},
        {"--daemon-rpc", "127.0.0.1:1"},    {"--coin-rpc-auth", "dash.conf"},
        {"--stratum-bind", "127.0.0.1:1"},  {"--p2p-bind", "127.0.0.1:1"},
        {"--peer", "127.0.0.1:1"},          {"--drops-enrol", std::string(64, 'a')},
        {"--carrier-synthetic-index", "1"}, {"--carrier-index-horizon", "1"},
        {"--carrier-index-patience-ms", "1"}, {"--settle-db", "settle_db"},
        {"--d-conf", "1"},                  {"--poll-ms", "1"},
        {"--oracle-patience-ms", "1"},      {"--i-understand-mainnet"},
    };
    expect_refused("c2pool-v37-btc-dash", dash, {});
    std::vector<std::string> all;
    for (const auto& in : inputs) {
        expect_refused("c2pool-v37-btc-dash", dash, in);
        all.insert(all.end(), in.begin(), in.end());
    }
    expect_refused("c2pool-v37-btc-dash", dash, all);
    expect_refused("c2pool-v37-btc-dash", dash, {"--version"});
    expect_refused("c2pool-v37-btc-dash", dash, {"--network", "regtest", "--help"});
    expect_help("c2pool-v37-btc-dash", dash);

    std::printf("v37_owed_retired_binary_kat: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
