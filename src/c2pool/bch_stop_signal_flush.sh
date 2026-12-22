#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest bch_stop_signal_flush: `c2pool-bch --pool` stopped by SIGTERM (what
# systemd sends on stop) or SIGINT (Ctrl-C) exits 0 and runs the shutdown
# flush at the end of bch::standup_pool_run, which writes the stat log
# (<data-dir>/testnet/bch/graph_db on regtest).
#
# The node runs on regtest with its coin peer pinned to a closed loopback port
# and the dashboard on another free loopback port, so it needs no network and
# no daemon. Both ports come from below the kernel's ephemeral range
# (net.ipv4.ip_local_port_range), the ports the kernel hands to outgoing
# connections, so another process's connection does not hold them. A run
# whose dashboard bind still fails with "Address already in use" starts again
# on new ports, up to kStartTries times. The dashboard takes its first stat sample 10 s after start, in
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

kStartTries=5

# The port range to pick from: 10000 up to the start of the ephemeral range;
# when that leaves fewer than 1000 ports, the range above it up to 65535.
port_lo=10000 port_hi=32767
if read -r eph_lo eph_hi < /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null; then
    if [ "$eph_lo" -gt 11000 ]; then
        port_hi=$((eph_lo - 1))
    elif [ "$eph_hi" -lt 64535 ]; then
        port_lo=$((eph_hi + 1)) port_hi=65535
    fi
fi

# A loopback port in that range that nothing listens on (a bash /dev/tcp
# connect fails).
free_port() {
    local p
    for _ in $(seq 1 200); do
        p=$(( port_lo + (RANDOM * 32768 + RANDOM) % (port_hi - port_lo + 1) ))
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
            echo "$p"; return 0
        fi
    done
    return 1
}

# Start the node on new ports and wait until its dashboard listens (up to
# 60 s). Sets dir, http_port and pid. Returns 0 when it listens, 2 when the
# dashboard bind failed with "Address already in use" (the caller starts
# again), 1 on any other failure.
start_node() {
    local sig=$1 peer_port
    dir=$(mktemp -d "${TMPDIR:-/tmp}/bch_stop_${sig}.XXXXXX")
    peer_port=$(free_port) || { echo "no free port"; return 1; }
    http_port=$(free_port) || { echo "no free port"; return 1; }
    while [ "$http_port" = "$peer_port" ]; do
        http_port=$(free_port) || { echo "no free port"; return 1; }
    done
    "$b" --pool --regtest --peer "127.0.0.1:$peer_port" \
         --http "127.0.0.1:$http_port" --data-dir "$dir" >"$dir/out.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 600); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$http_port") 2>/dev/null; then return 0; fi
        if grep -q 'Failed to start WebServer: .*Address already in use' "$dir/out.log"; then
            echo "SIG$sig: dashboard port 127.0.0.1:$http_port in use; starting again on new ports"
            kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            rm -rf "$dir"
            return 2
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    echo "SIG$sig: c2pool-bch did not start (dashboard 127.0.0.1:$http_port never listened)"
    kill -KILL "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    tail -n 40 "$dir/out.log"
    return 1
}

fails=0
run_one() {
    local sig=$1 dir http_port pid rc try started=2
    for try in $(seq 1 "$kStartTries"); do
        start_node "$sig"; started=$?
        [ "$started" -ne 2 ] && break
    done
    if [ "$started" -eq 2 ]; then
        echo "SIG$sig: the dashboard port was in use on all $kStartTries starts"
        return 1
    fi
    [ "$started" -eq 0 ] || return 1
    # The dashboard listens; wait for its first stat sample (10 s after start).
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
