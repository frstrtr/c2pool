#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest ltc_start_sh_explorer: start.sh's ltc arm starts explorer.py unless
# --no-explorer is given or the config says "explorer: false" (and no
# --explorer), or, with no YAML config, the TOML settings file c2pool-ltc
# reads (--settings, --data-dir, ~/.c2pool) gives web.explorer a value other
# than true (and no --explorer); it binds explorer.py to 127.0.0.1 unless the
# config names another address in "explorer_host:". Runs start.sh in dry-run mode (C2POOL_DRY_RUN=1)
# beside a stub c2pool-ltc; an "explorer:" line is the explorer.py command it
# would start. Also checks that explorer.py takes --host.
# Without python3 start.sh never starts explorer.py: Skipped (77).
start_sh=${1:?path to start.sh}
command -v python3 >/dev/null 2>&1 || exit 77
work=$(mktemp -d "${TMPDIR:-/tmp}/ltc-start-sh.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
cp "$start_sh" "$work/start.sh"
mkdir -p "$work/explorer" "$work/home"
cp "$(dirname "$start_sh")/explorer/c2pool_toml.py" "$work/explorer/" || exit 1
printf '#!/bin/sh\nexit 0\n' > "$work/c2pool-ltc"
chmod +x "$work/start.sh" "$work/c2pool-ltc"
mkdir -p "$work/config"
fail=0

# expect: started@<bind address> | off. Remaining args: start.sh's arguments.
run() {
    local name=$1 expect=$2; shift 2
    local out got line
    out=$(cd "${RUN_CWD:-$work}" && HOME="$work/home" C2POOL_DRY_RUN=1 bash "$work/start.sh" "$@" 2>&1)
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

# No YAML config: the TOML settings file's web.explorer, as c2pool-ltc reads it.
# toml FILE TEXT: write a settings file.
toml() { mkdir -p "$(dirname "$1")"; printf '%s\n' "$2" > "$1"; }
home_toml="$work/home/.c2pool/c2pool.toml"
toml "$home_toml" $'[web]\nexplorer = false'
run "~/.c2pool [web] explorer = false" off
run "~/.c2pool false + --explorer" started@127.0.0.1 --explorer
run "~/.c2pool false + YAML config (TOML not read)" started@127.0.0.1 config/plain.yaml
toml "$home_toml" $'[ltc.web]\nexplorer = "False"   # a comment'
run "~/.c2pool [ltc.web] explorer = \"False\"" off
toml "$home_toml" 'web = { explorer = false, port = 8080 }'
run "~/.c2pool web = { explorer = false }" off
toml "$home_toml" 'web.explorer = no'
run "~/.c2pool web.explorer = no" off
toml "$home_toml" $'[web]\nexplorer = true'
run "~/.c2pool explorer = true" started@127.0.0.1
toml "$home_toml" $'[dash.web]\nexplorer = false'
run "~/.c2pool [dash.web] only" started@127.0.0.1
rm -f "$home_toml"
toml "$work/s/my.toml" $'[web]\nexplorer = false'
run "--settings FILE explorer = false" off --settings "$work/s/my.toml"
toml "$work/dd/c2pool.toml" $'[web]\nexplorer = false'
run "--data-dir DIR explorer = false" off --data-dir "$work/dd"
run "--data-dir DIR + --explorer" started@127.0.0.1 --data-dir "$work/dd" --explorer
# A relative path is relative to the install directory (the node runs there),
# not to the directory start.sh is run from.
mkdir -p "$work/cwd/s" "$work/cwd/dd"
toml "$work/cwd/s/my.toml" $'[web]\nexplorer = true'
toml "$work/cwd/dd/c2pool.toml" $'[web]\nexplorer = true'
RUN_CWD="$work/cwd" run "relative --settings, run elsewhere" off --settings s/my.toml
RUN_CWD="$work/cwd" run "relative --data-dir, run elsewhere" off --data-dir dd
run "no settings file" started@127.0.0.1

# explorer.py gets the node token's file: <data dir>/web-admin.token.
token() {
    local name=$1 expect=$2; shift 2
    local got
    got=$(cd "$work/cwd" && HOME="$work/home" C2POOL_DRY_RUN=1 bash "$work/start.sh" "$@" 2>&1 \
              | sed -n 's/^explorer:.* --c2pool-token-file \([^ ]*\).*/\1/p')
    if [ "$got" = "$expect" ]; then
        echo "ok   $name: $got"
    else
        echo "FAIL $name: token file '$got', want '$expect'"; fail=1
    fi
}
token "default data dir" "$work/home/.c2pool/web-admin.token"
token "--data-dir DIR, token file" "$work/data/web-admin.token" --data-dir "$work/data"
token "relative --data-dir, token file" "$work/data/web-admin.token" --data-dir data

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
