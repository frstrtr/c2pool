// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #906: the v37 version-switch gate rejects an empty window.
// Rides bch_version_switch_floor_kat_test; its main() calls
// run_v37_empty_window_checks().
//
// The predicate and its dispatch are add-only and NOT wired: the v37
// activation PR makes check_share call version_switch_rejects. Until then
// check_share keeps the v36 predicate, and no production source names the v37
// ones (pinned below).
//
//   K1  the v36 predicate is unchanged: the empty window is admitted (oracle
//       parity) and the floored 60% table holds;
//   K2  the v37 predicate: the empty window is rejected; for total > 0 the
//       same answers as K1;
//   K3  the dispatch picks the predicate by the SHARE's version: switches up
//       to V36 keep the v36 answer, a switch to v37 (or above) gets the v37 one;
//   K5  version_follow(36, v37): Refused while successor_version(36) has no
//       v37 entry (master); once the v37 activation adds it, NeedsMajority and
//       the dispatch gives the v37 predicate;
//   K6  a v37 share on a v37 parent is no switch: version_follow is Ok with and
//       without history, so the gate is never reached;
//   UNWIRED: check_share still calls the v36 predicate, and no production
//   source under src/ (tests excluded) names version_switch_underweight_v37,
//   version_switch_rejects or kV37ShareVersion outside version_switch_gate.hpp.
//
// K4 (check_share over an empty window with the successor entry as the v37
// activation sets it), K6's check_share leg (a v37 share on a v37 parent
// admitted without the weights being read) and the check_share call pin land
// with the v37 activation PR.
// The expected answers are hand-written constants. kV37ShareVersion stands for
// the activation's number.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include <core/uint256.hpp>
#include <impl/bch/version_switch_gate.hpp>

#ifndef BCH_SHARE_CHECK_SRC
#error "BCH_SHARE_CHECK_SRC must point at src/impl/bch/share_check.hpp"
#endif
#ifndef BCH_REPO_SRC_DIR
#error "BCH_REPO_SRC_DIR must point at the repository's src/ directory"
#endif

namespace {

int failures = 0;
void check(bool cond, const std::string& label)
{
    std::cout << (cond ? "  PASS  " : "  FAIL  ") << label << "\n";
    if (!cond) ++failures;
}

constexpr int64_t V37 = bch::kV37ShareVersion;

struct Row { uint64_t a; uint64_t t; bool reject; };

// (a, total) -> rejected under the floored 60% rule; total > 0.
const Row kFloor[] = {
    {  60, 100, false}, {  59, 100, true},
    {  60, 101, false}, {  59, 101, true},     // 0.6T = 60.6: floor 60
    {   4,   7, false}, {   3,   7, true},     // 0.6T = 4.2:  floor 4
    { 100, 100, false}, {   0, 1000, true},
    {   1,   1, false},                        // floor(0.6) = 0: admitted
    {   0,   1, false},                        // no upgraded weight, floor 0: admitted
};

std::string squeeze(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    std::string out;
    for (char c : ss.str())
        if (c != ' ' && c != '\n' && c != '\t' && c != '\r')
            out += c;
    return out;
}

std::string row_label(const char* what, const Row& r)
{
    return std::string(what) + " a=" + std::to_string(r.a) + " T=" + std::to_string(r.t)
         + (r.reject ? " -> REJECT" : " -> ADMIT");
}

} // namespace

int run_v37_empty_window_checks()
{
    std::cout << "[bch #906 v37 empty-window KAT]\n";
    const int before = failures;
    const uint288 zero(0);

    // The v37 share version is the literal 37 (the activation's number).
    check(bch::kV37ShareVersion == 37, "v37 share version is 37");

    // K1: the v36 predicate.
    check(!bch::version_switch_underweight(zero, zero), "K1 v36: empty window -> ADMIT (oracle parity)");
    for (const auto& r : kFloor)
        check(bch::version_switch_underweight(uint288(r.a), uint288(r.t)) == r.reject, row_label("K1 v36", r));

    // K2: the v37 predicate.
    check(bch::version_switch_underweight_v37(zero, zero), "K2 v37: empty window -> REJECT");
    for (const auto& r : kFloor)
        check(bch::version_switch_underweight_v37(uint288(r.a), uint288(r.t)) == r.reject, row_label("K2 v37", r));

    // K3: dispatch by the share's version.
    struct Switch { int64_t parent; int64_t share; bool empty_rejects; };
    const Switch switches[] = {
        {17, 35, false}, {32, 35, false}, {33, 35, false}, {34, 35, false},
        {35, 36, false},
        {36, V37, true},
        {V37, V37 + 1, true},   // any version above v37 fails closed too
    };
    for (const auto& s : switches) {
        const std::string pair = "V" + std::to_string(s.share) + " after V" + std::to_string(s.parent);
        check(bch::version_switch_rejects(s.parent, s.share, zero, zero) == s.empty_rejects,
              "K3 " + pair + ": empty window -> " + (s.empty_rejects ? "REJECT" : "ADMIT"));
        for (const auto& r : kFloor)
            check(bch::version_switch_rejects(s.parent, s.share, uint288(r.a), uint288(r.t)) == r.reject,
                  row_label(("K3 " + pair).c_str(), r));
    }

    // K5: reachable only through the v37 activation's successor entry. On
    // master only the else arm runs; the first arm runs once the activation
    // adds 36 -> v37 to successor_version().
    if (bch::successor_version(36) == V37) {
        check(bch::version_follow(36, V37, true) == bch::VersionFollow::NeedsMajority,
              "K5 activation: V37 after V36 with history -> needs 60%");
        check(bch::version_switch_rejects(36, V37, zero, zero), "K5 activation: that gate rejects an empty window");
    } else {
        check(bch::successor_version(36) == 0, "K5 master: V36 has no successor yet");
        check(bch::version_follow(36, V37, true) == bch::VersionFollow::Refused,
              "K5 master: V37 after V36 with history -> refused, the v37 predicate is unreachable");
        check(bch::version_follow(36, V37, false) == bch::VersionFollow::Ok,
              "K5 master: V37 after V36 without history -> ok, no switch and no gate");
    }

    // K6: no switch, no gate.
    check(bch::version_follow(V37, V37, true) == bch::VersionFollow::Ok, "K6 V37 after V37 with history -> ok");
    check(bch::version_follow(V37, V37, false) == bch::VersionFollow::Ok, "K6 V37 after V37 without history -> ok");

    // UNWIRED: check_share keeps the v36 predicate until the v37 activation.
    // The whole boundary block is pinned, from the weight loop to its break,
    // so a check slipped in beside the v36 call (an empty-window reject of its
    // own) breaks the pin too.
    {
        const std::string sc = squeeze(BCH_SHARE_CHECK_SRC);
        const std::string block =
            "for(auto&[ver,w]:weights){"
            "total_weight=total_weight+w;"
            "if(static_cast<int64_t>(ver)==share_ver)new_ver_weight=new_ver_weight+w;"
            "}"
            "//Canonical:counts.get(self.VERSION,0)<sum(counts)*60//100//(flooredthreshold--seeversion_switch_gate.hpp)if(version_switch_underweight(new_ver_weight,total_weight))throwstd::invalid_argument(\"switchwithoutenoughhashpowerupgraded\");"
            "break;"
            "}";
        check(sc.find(block) != std::string::npos,
              "check_share: the v36 predicate alone still decides the boundary share");
        check(sc.find("version_switch_rejects(") == std::string::npos,
              "check_share: does not call the v37 dispatch yet");
    }

    // UNWIRED: no BCH production source names the v37 predicate, its dispatch
    // or the v37 version constant. version_switch_gate.hpp defines them and
    // tests may use them. A file counts as BCH when it sits under impl/bch/ or
    // includes an impl/bch/ header (the only way to reach these names), so a
    // v37 symbol of the same name in another lane is not flagged. Paths are
    // taken relative to src/, so the checkout's own location cannot hide a file.
    {
        namespace fs = std::filesystem;
        const char* names[] = {"version_switch_underweight_v37", "version_switch_rejects", "kV37ShareVersion"};
        const fs::path root(BCH_REPO_SRC_DIR);
        const std::string kGate = "impl/bch/version_switch_gate.hpp";
        const std::string kShareCheck = "impl/bch/share_check.hpp";
        std::size_t scanned = 0, unreadable = 0, gate_names = 0;
        bool share_check_read = false;
        std::string offenders;
        for (const auto& e : fs::recursive_directory_iterator(root)) {
            if (!e.is_regular_file())
                continue;
            const auto& p = e.path();
            const auto ext = p.extension().string();
            if (ext != ".hpp" && ext != ".cpp" && ext != ".h" && ext != ".hh" && ext != ".cc"
                && ext != ".c" && ext != ".inc" && ext != ".ipp" && ext != ".tpp")
                continue;
            const std::string rel = p.lexically_relative(root).generic_string();
            const std::string slashed = "/" + rel;
            if (slashed.find("/test/") != std::string::npos || slashed.find("/tests/") != std::string::npos)
                continue;
            std::ifstream f(p);
            if (!f) {
                ++unreadable;
                continue;
            }
            std::stringstream ss;
            ss << f.rdbuf();
            const std::string body = ss.str();
            ++scanned;
            if (rel == kGate) {
                for (const char* n : names)
                    if (body.find(n) != std::string::npos)
                        ++gate_names;
                continue;
            }
            if (rel == kShareCheck)
                share_check_read = body.find("version_switch_underweight(") != std::string::npos;
            const bool bch = rel.rfind("impl/bch/", 0) == 0 || body.find("impl/bch/") != std::string::npos;
            if (!bch)
                continue;
            for (const char* n : names)
                if (body.find(n) != std::string::npos)
                    offenders += " " + rel + " (" + n + ")";
        }
        check(scanned > 1000, "unwired: scanned " + std::to_string(scanned) + " production sources under src/");
        check(unreadable == 0, "unwired: every production source was read (" + std::to_string(unreadable) + " unreadable)");
        check(gate_names == 3, "unwired: the scan sees all three names in " + kGate);
        check(share_check_read, "unwired: the scan read " + kShareCheck + " and its v36 call");
        check(offenders.empty(), "unwired: no BCH production source names the v37 predicate" + offenders);
    }

    std::cout << (failures == before ? "[OK] " : "[FAIL] ") << "bch #906 v37 empty-window KAT, "
              << failures - before << " failure(s)\n";
    return failures - before;
}
