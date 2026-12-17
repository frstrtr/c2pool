#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest bch_stop_signal_flush: `c2pool-bch --pool` stopped by SIGTERM (what
# systemd sends on stop) or SIGINT (Ctrl-C) exits 0 and runs the shutdown
# flush at the end of bch::standup_pool_run, which writes the stat log
# (<data-dir>/testnet/bch/graph_db on regtest).
#
# The node runs on regtest with its coin peer pinned to a closed loopback port
# and the dashboard on another free loopback port, so it needs no network and
# no daemon. The dashboard takes its first stat sample 10 s after start, in
# memory; the periodic save to disk runs every 100 s. Each run here is stopped
# 12 s after start, so a graph_db file holding that sample can only come from
# the shutdown flush.
#
# Without a SIGINT/SIGTERM handler the signal ends the process at once: the
# exit status is 128+signal and no graph_db file is written.
# A build that did not produce c2pool-bch reports Skipped (77).
b=${1:?c2pool-bch binary}
[ -x "$b" ] || exit 77

# Background jobs of a non-interactive shell start with SIGINT ignored;
# job control gives them the default disposition, as a service has.
set -m

# A loopback port nothing listens on (bash /dev/tcp connect fails).
free_port() {
    local p
    for _ in $(seq 1 200); do
        p=$(( 20000 + RANDOM % 40000 ))
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
            echo "$p"; return 0
        fi
    done
    return 1
}

fails=0
run_one() {
    local sig=$1 dir peer_port http_port pid rc up=0
    dir=$(mktemp -d "${TMPDIR:-/tmp}/bch_stop_${sig}.XXXXXX")
    peer_port=$(free_port) || { echo "no free port"; return 1; }
    http_port=$(free_port) || { echo "no free port"; return 1; }
    "$b" --pool --regtest --peer "127.0.0.1:$peer_port" \
         --http "127.0.0.1:$http_port" --data-dir "$dir" >"$dir/out.log" 2>&1 &
    pid=$!
    # Wait for the dashboard to accept connections (up to 60 s), then for its
    # first stat sample (10 s after start).
    for _ in $(seq 1 600); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$http_port") 2>/dev/null; then up=1; break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if [ "$up" -ne 1 ]; then
        echo "SIG$sig: c2pool-bch did not start (dashboard 127.0.0.1:$http_port never listened)"
        kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tail -n 40 "$dir/out.log"
        return 1
    fi
    sleep 12
    if [ -e "$dir/testnet/bch/graph_db" ]; then
        echo "SIG$sig: graph_db exists before the stop signal; the check cannot tell"
        kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        return 1
    fi
    local t0=$SECONDS
    kill -"$sig" "$pid"
    # Up to 30 s for the shutdown; past that it counts as hung.
    for _ in $(seq 1 300); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "SIG$sig: still running 30 s after the signal; killed"
        kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tail -n 40 "$dir/out.log"
        return 1
    fi
    wait "$pid"; rc=$?
    local ok=1
    if [ "$rc" -ne 0 ]; then
        echo "SIG$sig: exit status $rc (0 expected; $((128 + $(kill -l "$sig"))) means ended by the signal)"
        ok=0
    fi
    if [ ! -s "$dir/testnet/bch/graph_db" ]; then
        echo "SIG$sig: no stat log at $dir/testnet/bch/graph_db (the shutdown flush did not run)"
        ok=0
    elif ! grep -q '"t":' "$dir/testnet/bch/graph_db"; then
        echo "SIG$sig: the stat log holds no entry (the sample taken 10 s after start is missing)"
        ok=0
    fi
    if [ "$ok" -eq 1 ]; then
        echo "SIG$sig: exit 0 after $((SECONDS - t0)) s; shutdown flush wrote $(wc -c <"$dir/testnet/bch/graph_db") bytes to graph_db"
        grep -E 'received signal|\[StatLog\] Saved' "$dir/out.log" | sed 's/^/    /'
        rm -rf "$dir"
        return 0
    fi
    echo "    last lines of the node's output:"
    tail -n 15 "$dir/out.log" | sed 's/^/    /'
    rm -rf "$dir"
    return 1
}

run_one TERM || fails=$((fails + 1))
run_one INT  || fails=$((fails + 1))
if [ "$fails" -ne 0 ]; then
    echo "FAIL: $fails of 2 stop signals skipped the shutdown flush"
    exit 1
fi
echo "PASS: SIGTERM and SIGINT both stop c2pool-bch through the shutdown flush"
