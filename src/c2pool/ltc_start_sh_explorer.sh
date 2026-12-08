#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest ltc_start_sh_explorer: start.sh's ltc arm starts explorer.py unless
# --no-explorer is given or the config says "explorer: false" (and no
# --explorer), and binds it to 127.0.0.1 unless the config names another
# address in "explorer_host:". Runs start.sh in dry-run mode (C2POOL_DRY_RUN=1)
# beside a stub c2pool-ltc; an "explorer:" line is the explorer.py command it
# would start. Also checks that explorer.py takes --host.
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

# expect: started@<bind address> | off. Remaining args: start.sh's arguments.
run() {
    local name=$1 expect=$2; shift 2
    local out got line
    out=$(cd "$work" && C2POOL_DRY_RUN=1 bash ./start.sh "$@" 2>&1)
    line=$(printf '%s\n' "$out" | grep '^explorer:.*explorer\.py' | head -1)
    if [ -n "$line" ]; then
        got="started@$(printf '%s\n' "$line" | sed -n 's/.* --host \([^ ]*\) .*/\1/p')"
    else
        got=off
    fi
    if [ "$got" = "$expect" ]; then
        echo "ok   $name: $got"
    else
        echo "FAIL $name: explorer $got, want $expect"; printf '%s\n' "$out" | sed 's/^/     /'
        fail=1
    fi
}
cfg() { printf '# c2pool LTC config\n%s\n' "$2" > "$work/config/$1"; }

# Default on, bound to 127.0.0.1: no config at all, and a config without the key.
run "no config" started@127.0.0.1
cfg plain.yaml "web_port: 8080"
run "config without explorer" started@127.0.0.1 config/plain.yaml
# Off by config.
cfg off.yaml "explorer: false"
run "explorer: false" off config/off.yaml
cfg off2.yaml "explorer: False   # a comment"
run "explorer: False # comment" off config/off2.yaml
cfg on.yaml "explorer: true"
run "explorer: true" started@127.0.0.1 config/on.yaml
# Off by flag; the command line wins over the config.
run "--no-explorer" off --no-explorer
run "explorer: true + --no-explorer" off config/on.yaml --no-explorer
run "explorer: false + --explorer" started@127.0.0.1 config/off.yaml --explorer
# The bind address the config names.
cfg pub.yaml "explorer_host: 0.0.0.0   # every interface"
run "explorer_host: 0.0.0.0" started@0.0.0.0 config/pub.yaml
cfg quoted.yaml 'explorer_host: "10.8.0.1"'
run "explorer_host: \"10.8.0.1\"" started@10.8.0.1 config/quoted.yaml

# explorer.py takes --host and binds it.
ex="$(dirname "$start_sh")/explorer/explorer.py"
if [ -f "$ex" ]; then
    if timeout 60 python3 -I "$ex" --help 2>/dev/null | grep -q -- '--host HOST' \
       && grep -q 'ThreadedServer((args.host, args.web_port), ExplorerHandler)' "$ex"; then
        echo "ok   explorer.py --host"
    else
        echo "FAIL explorer.py: no --host option, or the server does not bind it"; fail=1
    fi
else
    echo "FAIL explorer.py not found at $ex"; fail=1
fi
exit "$fail"
