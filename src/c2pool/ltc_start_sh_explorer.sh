#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest ltc_start_sh_explorer: start.sh's ltc arm starts explorer.py unless
# --no-explorer is given or the config says "explorer: false" (and no
# --explorer). Runs start.sh in dry-run mode (C2POOL_DRY_RUN=1) beside a stub
# c2pool-ltc; an "explorer:" line is the explorer.py command it would start.
# Without python3 start.sh never starts explorer.py: Skipped (77).
start_sh=${1:?path to start.sh}
command -v python3 >/dev/null 2>&1 || exit 77
work=$(mktemp -d "${TMPDIR:-/tmp}/ltc-start-sh.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
cp "$start_sh" "$work/start.sh"
printf '#!/bin/sh\nexit 0\n' > "$work/c2pool-ltc"
chmod +x "$work/start.sh" "$work/c2pool-ltc"
mkdir -p "$work/config"
fail=0

# expect: started | off. Remaining args: start.sh's arguments.
run() {
    local name=$1 expect=$2; shift 2
    local out got
    out=$(cd "$work" && C2POOL_DRY_RUN=1 bash ./start.sh "$@" 2>&1)
    if printf '%s\n' "$out" | grep -q '^explorer:.*explorer\.py'; then got=started; else got=off; fi
    if [ "$got" = "$expect" ]; then
        echo "ok   $name: $got"
    else
        echo "FAIL $name: explorer $got, want $expect"; printf '%s\n' "$out" | sed 's/^/     /'
        fail=1
    fi
}
cfg() { printf '# c2pool LTC config\n%s\n' "$2" > "$work/config/$1"; }

# Default on: no config at all, and a config without the key.
run "no config" started
cfg plain.yaml "web_port: 8080"
run "config without explorer" started config/plain.yaml
# Off by config.
cfg off.yaml "explorer: false"
run "explorer: false" off config/off.yaml
cfg off2.yaml "explorer: False   # not now"
run "explorer: False # comment" off config/off2.yaml
cfg on.yaml "explorer: true"
run "explorer: true" started config/on.yaml
# Off by flag; the command line wins over the config.
run "--no-explorer" off --no-explorer
run "explorer: true + --no-explorer" off config/on.yaml --no-explorer
run "explorer: false + --explorer" started config/off.yaml --explorer
exit "$fail"
