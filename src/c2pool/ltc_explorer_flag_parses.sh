#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest ltc_explorer_flag_parses: c2pool-ltc takes --explorer and --no-explorer.
#   1. `c2pool-ltc --no-explorer --explorer --help` exits 0 without "Unknown
#      argument" (--help is read inside the argument loop, after both flags).
#   2. `--no-explorer --dump-resolved-config` reports web.explorer=false from
#      the command line (the catalog row web.explorer covers c2pool-ltc).
# A build that did not produce c2pool-ltc reports Skipped (77).
b=${1:?c2pool-ltc binary}
[ -x "$b" ] || exit 77
fail=0

out=$("$b" --no-explorer --explorer --help 2>&1); rc=$?
if printf '%s' "$out" | grep -q 'Unknown argument'; then
    echo "FAIL c2pool-ltc --no-explorer --explorer --help: Unknown argument (rc=$rc)"; fail=1
elif [ "$rc" -ne 0 ]; then
    echo "FAIL c2pool-ltc --no-explorer --explorer --help: rc=$rc"; fail=1
else
    echo "ok   --no-explorer --explorer --help: rc 0"
fi

dd=$(mktemp -d "${TMPDIR:-/tmp}/ltc-explorer-flag.XXXXXX") || exit 1
trap 'rm -rf "$dd"' EXIT
out=$("$b" --data-dir "$dd" --no-explorer --dump-resolved-config 2>&1); rc=$?
if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qx 'web.explorer=false source=cli'; then
    echo "ok   --no-explorer: web.explorer=false source=cli"
else
    echo "FAIL --no-explorer --dump-resolved-config: rc=$rc, no 'web.explorer=false source=cli' line"
    printf '%s\n' "$out" | grep -E '^web\.' | head -20
    fail=1
fi
exit "$fail"
