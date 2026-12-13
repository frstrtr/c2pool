#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest ltc_regtest_flag_parses: `c2pool-ltc --regtest --help` exits 0 without
# "Unknown argument". --help is read inside the argument loop, after --regtest,
# so the run goes through the --regtest branch. Without its `continue` the
# argument fell through to "Unknown argument: --regtest" and exit 1.
# A build that did not produce c2pool-ltc reports Skipped (77).
b=${1:?c2pool-ltc binary}
[ -x "$b" ] || exit 77
out=$("$b" --regtest --help 2>&1); rc=$?
if printf '%s' "$out" | grep -q 'Unknown argument'; then
    echo "c2pool-ltc --regtest --help: Unknown argument (rc=$rc)"
    exit 1
fi
[ "$rc" -eq 0 ] || echo "c2pool-ltc --regtest --help: rc=$rc"
exit "$rc"
