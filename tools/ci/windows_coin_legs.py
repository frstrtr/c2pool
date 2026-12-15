#!/usr/bin/env python3
"""Pick the coins whose Windows build a pull request can change.

build.yml's windows-coin job compiles c2pool-<coin> with MSVC for every coin
this prints. Run from the repository root:

  python3 tools/ci/windows_coin_legs.py --base <sha> [--ltc-covered]
  git diff --name-only A B | python3 tools/ci/windows_coin_legs.py --stdin

Output: one line `coins=<JSON array>` (for $GITHUB_OUTPUT) on stdout; the coins
each changed path selected go to stderr.

Rules, per changed path (classify() below):
  1. Build inputs every coin reads (root CMakeLists.txt, conanfile*, conan.lock,
     cmake/, include/, ci/conan/windows-msvc.profile, build.yml): every coin.
  2. dashbls build scripts and the provision-dashbls-win64 action: dash.
  3. Under src/: a file that is not C/C++/assembly source or a CMake file, a
     test source (a tests?/ directory, src/c2pool/*_kat*, test_*.cpp): none.
  4. Coin paths (COIN_ROWS): src/impl/<coin>/, src/c2pool/main_<coin>*,
     src/c2pool/<coin>_*: that coin. The LTC family (src/impl/ltc, doge, nmc;
     src/c2pool/ltc/) selects ltc: c2pool-ltc compiles all of it, and the
     other binaries that link those libraries compile the same translation
     units with the same flags. src/impl/bitcoin_family is shared code (the
     btc, ltc, dgb and dash sources include it): every coin.
  5. CMake files of test, v37 and XMR targets (they only change the configure
     step every leg runs): ltc. Their other files: none.
  6. Anything else under src/ (core, pool, sharechain, btclibs, the shared
     src/c2pool code and CMakeLists.txt): every coin.
  7. Anything else (docs, web-static, ui, scripts, tests/, other workflows):
     none.
A pull request builds only the coins these rules select: a change under one
coin's paths builds that coin, and a change to shared core, build or CMake
inputs builds every coin. A cross-coin include (main_ltc.cpp includes
src/impl/dgb headers) is not followed on pull requests; the nightly and
release Windows builds compile every coin and catch it there.

--include-closure also selects, for a changed path, every coin whose own
sources (main_<coin>.cpp and the non-test sources under its src/impl
directories) #include it, directly or through other headers.

--ltc-covered drops ltc: build.yml's windows job builds the `c2pool` target
(main_ltc.cpp, the c2pool-ltc link set) in the same run.

Fail-open: if the diff cannot be read, is empty, or the closure scan (with
--include-closure) fails, every coin is printed.
"""
import argparse
import json
import os
import re
import subprocess
import sys

COINS = ("btc", "ltc", "dgb", "dash", "bch", "bip110")

SHARED = re.compile(
    r"^(CMakeLists\.txt|conanfile\.(txt|py)|conan\.lock|cmake/.*|include/.*"
    r"|ci/conan/windows-msvc\.profile|\.github/workflows/build\.yml)$")
DASH_EXTRA = re.compile(
    r"^(scripts/build_dashbls(_win64)?\.sh|\.github/actions/provision-dashbls-win64/.*)$")
CONFIGURE_ONLY_OUTSIDE_SRC = re.compile(r"^(test|ci/sentinel)/(.*/)?CMakeLists\.txt$")
SOURCE = re.compile(r"\.(c|cc|cpp|cxx|h|hh|hpp|hxx|inc|ipp|S|asm)$")
TEST = re.compile(r"(^|/)tests?/")
KAT = re.compile(r"^src/c2pool/([^/]*_kat(_headers)?\.(cpp|hpp)|test_[^/]*\.cpp)$")
SIDE = re.compile(r"^src/(impl/xmr|c2pool/v37|sharechain/v37)/|^src/c2pool/(main_xmr|xmr_)")

COIN_ROWS = [
    (re.compile(r"^src/impl/bch/|^src/c2pool/(main_bch|bch_)[^/]*$"), ("bch",)),
    (re.compile(r"^src/impl/dash/|^src/c2pool/(main_dash|dash_)[^/]*$"), ("dash",)),
    (re.compile(r"^src/impl/bip110/|^src/c2pool/(main_bip110|bip110_)[^/]*$"), ("bip110",)),
    (re.compile(r"^src/impl/dgb/|^src/c2pool/(main_dgb|dgb_)[^/]*$"), ("dgb",)),
    (re.compile(r"^src/impl/btc/|^src/c2pool/(main_btc|btc_)[^/]*$"), ("btc",)),
    (re.compile(r"^src/impl/(ltc|doge|nmc)/"
                r"|^src/c2pool/(main_ltc|ltc_)[^/]*$|^src/c2pool/ltc/"), ("ltc",)),
    (re.compile(r"^src/impl/bitcoin_family/"), COINS),
]

# A coin's own sources: the include-closure seeds.
OWN = {
    "btc": ("src/c2pool/main_btc.cpp", "src/impl/btc"),
    "ltc": ("src/c2pool/main_ltc.cpp", "src/impl/ltc", "src/impl/doge",
            "src/impl/nmc", "src/impl/bitcoin_family"),
    "dgb": ("src/c2pool/main_dgb.cpp", "src/impl/dgb"),
    "dash": ("src/c2pool/main_dash.cpp", "src/impl/dash"),
    "bch": ("src/c2pool/main_bch.cpp", "src/impl/bch"),
    "bip110": ("src/c2pool/main_bip110.cpp", "src/impl/bip110"),
}
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', re.M)
INCLUDE_ROOTS = ("src", ".", "include")


def classify(path):
    if SHARED.match(path):
        return COINS
    if DASH_EXTRA.match(path):
        return ("dash",)
    if CONFIGURE_ONLY_OUTSIDE_SRC.match(path):
        return ("ltc",)
    if not path.startswith("src/"):
        return ()
    name = path.rsplit("/", 1)[-1]
    cmake = name == "CMakeLists.txt" or name.endswith(".cmake")
    if not cmake and (not SOURCE.search(name) or TEST.search(path) or KAT.match(path)):
        return ()
    for rx, coins in COIN_ROWS:
        if rx.match(path):
            return coins
    if TEST.search(path) or SIDE.match(path):
        return ("ltc",) if cmake else ()
    return COINS


def include_closure(seeds):
    """Repo-relative paths reachable from seeds through #include lines."""
    seen, todo = set(), list(seeds)
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        try:
            with open(f, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        for inc in INCLUDE.findall(text):
            for base in (os.path.dirname(f),) + INCLUDE_ROOTS:
                cand = os.path.normpath(os.path.join(base, inc))
                if os.path.isfile(cand):
                    todo.append(cand)
                    break
    return seen


def own_sources(entries):
    out = []
    for e in entries:
        if os.path.isfile(e):
            out.append(e)
            continue
        for dirpath, dirnames, filenames in os.walk(e):
            dirnames[:] = [d for d in dirnames if d not in ("test", "tests")]
            out += [os.path.join(dirpath, n) for n in filenames
                    if n.endswith((".c", ".cc", ".cpp", ".cxx"))]
    return out


def changed_files(base):
    if subprocess.run(["git", "cat-file", "-e", base + "^{commit}"],
                      capture_output=True).returncode != 0:
        subprocess.run(["git", "fetch", "--no-tags", "--depth=1", "origin", base],
                       capture_output=True, check=True)
    out = subprocess.run(["git", "diff", "--no-renames", "--name-only", base, "HEAD"],
                         capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line]


def select(files, closure=False):
    closures = ({c: include_closure(own_sources(OWN[c])) for c in COINS}
                if closure else {c: set() for c in COINS})
    selected = set()
    for f in files:
        coins = set(classify(f))
        coins.update(c for c in COINS if os.path.normpath(f) in closures[c])
        selected |= coins
        print("  %s -> %s" % (f, ",".join(c for c in COINS if c in coins) or "-"),
              file=sys.stderr)
    return selected


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--base", help="diff <sha>..HEAD in this checkout")
    src.add_argument("--stdin", action="store_true", help="read changed paths from stdin")
    ap.add_argument("--ltc-covered", action="store_true",
                    help="the windows job builds the c2pool target in this run")
    ap.add_argument("--include-closure", action="store_true",
                    help="also select coins whose own sources #include a changed path")
    args = ap.parse_args()
    try:
        files = (sys.stdin.read().split() if args.stdin else changed_files(args.base))
        if not files:
            raise RuntimeError("no changed files")
        selected = select(files, closure=args.include_closure)
    except Exception as exc:  # fail-open: build every coin
        print("::warning title=Windows coin legs::%s; building every coin" % exc,
              file=sys.stderr)
        selected = set(COINS)
    if args.ltc_covered and "ltc" in selected:
        selected.discard("ltc")
        print("  ltc: built by the windows job (c2pool target)", file=sys.stderr)
    print("coins=" + json.dumps([c for c in COINS if c in selected], separators=(",", ":")))


if __name__ == "__main__":
    main()
