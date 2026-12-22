#!/usr/bin/env bash
# dgb embedded-standalone daemonless boot smoke, offline over loopback.
#
# Boots the already-built c2pool-dgb daemonless (no digibyted, no
# --coin-daemon) TWICE on 127.0.0.1, both --offline (no coin or DOGE peer
# discovery, no default sharechain seed, sharechain dials only to the named
# --sharechain-addnode peers):
#   - a fixture server: its --data-dir holds the recorded sharechain store
#     (tests/fixtures/dgb/, recorded mainnet V35 shares), which it loads at
#     start and serves; it names 127.0.0.1:1 as its only peer (refused);
#   - the smoke node: an empty --data-dir, --sharechain-addnode naming the
#     fixture server, and the operator dashboard (--http).
# Within a BOUNDED window it asserts:
#   1. both processes stay up (no early crash / exit), through the whole
#      window;
#   2. both log the "offline:" line;
#   3. the smoke node's HTTP endpoint returns 200 (/node_info);
#   4. the smoke node downloads the fixture's shares from 127.0.0.1 in at least
#      MIN_BATCHES share replies (the download and verify path);
#   5. neither node resolves a DNS seed, fetches an HTTP seed, arms coin peer
#      discovery, or dials or asks a sharechain address other than 127.0.0.1.
# No step reaches the internet; the coin network's reachability is not part of
# this smoke.
#
# Listeners: both nodes' HTTP is bound to 127.0.0.1 (--http). c2pool-dgb has no
# listen-address flag for the sharechain port, so each node's sharechain
# listener (--sharechain-port) binds all interfaces; neither dials anything but
# 127.0.0.1. --offline binds a sharechain listener only when --sharechain-port
# is given, as both nodes here do.
set -euo pipefail

BUILD_DIR="${BUILD_DIR:-build_ci}"
HTTP_PORT="${HTTP_PORT:-8092}"
SERVER_HTTP_PORT="${SERVER_HTTP_PORT:-8093}"
SMOKE_SC_PORT="${SMOKE_SC_PORT:-15025}"     # the smoke node's sharechain listener
SERVER_SC_PORT="${SERVER_SC_PORT:-15024}"   # the fixture server's sharechain listener
BOOT_GRACE="${BOOT_GRACE:-20}"              # seconds to let each engine bind + load
SMOKE_WINDOW="${SMOKE_WINDOW:-120}"         # max seconds to observe the download
MIN_BATCHES="${MIN_BATCHES:-4}"             # share replies the smoke node must take
FIXTURE="${FIXTURE:-tests/fixtures/dgb/sharechain-v35.tar}"
FIXTURE_SHA256="${FIXTURE_SHA256:-$(grep -oE '^sha256: [0-9a-f]{64}' tests/fixtures/dgb/README.md | cut -d' ' -f2)}"

# Locate the binary (default cmake layout, with a find fallback).
BIN="${BIN:-$BUILD_DIR/src/c2pool/c2pool-dgb}"
if [ ! -x "$BIN" ]; then
  BIN="$(find "$BUILD_DIR" -type f -name c2pool-dgb -perm -u+x 2>/dev/null | head -1 || true)"
fi
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "::error::c2pool-dgb binary not found under $BUILD_DIR"; exit 1; }
[ -f "$FIXTURE" ] || { echo "::error::sharechain fixture $FIXTURE not found"; exit 1; }
got_sha="$(sha256sum "$FIXTURE" | cut -d' ' -f1)"
[ "$got_sha" = "$FIXTURE_SHA256" ] || { echo "::error::fixture sha256 $got_sha, expected $FIXTURE_SHA256"; exit 1; }

DATA_DIR="$(mktemp -d /tmp/c2pool-dgb-smoke.XXXXXX)"
SERVER_DIR="$(mktemp -d /tmp/c2pool-dgb-fixture.XXXXXX)"
LOG="$DATA_DIR/node.log"
SERVER_LOG="$SERVER_DIR/server.log"
NODE_PID=""
SERVER_PID=""
cleanup() {
  for pid in "$NODE_PID" "$SERVER_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$DATA_DIR" "$SERVER_DIR" 2>/dev/null || true
}
trap cleanup EXIT

dump_logs() {
  echo "---- smoke node.log (tail) ----"; tail -80 "$LOG" 2>/dev/null || true
  echo "---- fixture server.log (tail) ----"; tail -80 "$SERVER_LOG" 2>/dev/null || true
}
fail() { echo "::error::$*"; dump_logs; exit 1; }
alive() { kill -0 "$1" 2>/dev/null; }

# The fixture server: the recorded store under <data-dir>/digibyte/.
mkdir -p "$SERVER_DIR/digibyte"
tar -xf "$FIXTURE" -C "$SERVER_DIR/digibyte"
echo "[dgb-smoke] binary: $BIN"
echo "[dgb-smoke] fixture server: --offline, sharechain 127.0.0.1:$SERVER_SC_PORT, $(basename "$FIXTURE")"
"$BIN" --run --offline --sharechain-port "$SERVER_SC_PORT" --sharechain-addnode 127.0.0.1:1 \
  --http "127.0.0.1:$SERVER_HTTP_PORT" --data-dir "$SERVER_DIR" > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
deadline=$(( SECONDS + BOOT_GRACE ))
until grep -q "sharechain peer listening on port $SERVER_SC_PORT" "$SERVER_LOG" 2>/dev/null; do
  alive "$SERVER_PID" || fail "the fixture server exited during boot"
  [ "$SECONDS" -lt "$deadline" ] || fail "the fixture server did not listen on $SERVER_SC_PORT within ${BOOT_GRACE}s"
  sleep 1
done

echo "[dgb-smoke] smoke node: --offline --sharechain-addnode 127.0.0.1:$SERVER_SC_PORT --http 127.0.0.1:$HTTP_PORT (no digibyted)"
"$BIN" --run --offline --sharechain-port "$SMOKE_SC_PORT" --sharechain-addnode "127.0.0.1:$SERVER_SC_PORT" \
  --http "127.0.0.1:$HTTP_PORT" --data-dir "$DATA_DIR" > "$LOG" 2>&1 &
NODE_PID=$!

# 1) both stay up through the boot grace
sleep "$BOOT_GRACE"
alive "$NODE_PID" || fail "c2pool-dgb exited during boot grace — engine did not stay up"
alive "$SERVER_PID" || fail "the fixture server exited during the smoke node's boot"
echo "[dgb-smoke] both engines up after ${BOOT_GRACE}s"

# 2) both are offline
for f in "$LOG" "$SERVER_LOG"; do
  grep -q "\[DGB\] offline: coin P2P discovery off" "$f" || fail "no offline line in $(basename "$f")"
done
echo "[dgb-smoke] both nodes offline"

# 3) HTTP ENGINE endpoint returns 200 (/node_info)
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/node_info" || true)"
[ "$code" = "200" ] || fail "HTTP engine endpoint /node_info returned '$code' (expected 200)"
echo "[dgb-smoke] HTTP engine endpoint 200 OK (/node_info)"

# 4) the download from the fixture server, over loopback
deadline=$(( SECONDS + SMOKE_WINDOW ))
batches=0
while [ "$SECONDS" -lt "$deadline" ]; do
  alive "$NODE_PID" || fail "c2pool-dgb exited mid-download"
  alive "$SERVER_PID" || fail "the fixture server exited mid-download"
  batches="$(grep -cE "\[Pool\] Received [0-9]+ shares for download request" "$LOG" || true)"
  [ "$batches" -ge "$MIN_BATCHES" ] && break
  sleep 3
done
received="$( { grep -oE "\[Pool\] Received [0-9]+ shares for download request" "$LOG" || true; } | { grep -oE "[0-9]+" || true; } | awk '{s+=$1} END {print s+0}')"
[ "$batches" -ge "$MIN_BATCHES" ] || fail "the smoke node took $batches share replies ($received shares) from the fixture server within ${SMOKE_WINDOW}s (want >= $MIN_BATCHES)"
grep -qE "Processing [0-9]+ shares from 127\.0\.0\.1" "$LOG" || fail "no share batch processed from 127.0.0.1"
echo "[dgb-smoke] downloaded $received shares in $batches replies from 127.0.0.1:$SERVER_SC_PORT"

# 5) nothing left loopback, on either node
for f in "$LOG" "$SERVER_LOG"; do
  name="$(basename "$f")"
  if grep -qE "Resolving [0-9]+ DNS seeds|DNS seeds:|Fetching peers from|HTTP seed |Fixed seed|DgbCoinPeerManager started|coin-network peer discovery ARMED" "$f"; then
    fail "$name shows coin peer discovery or a seed lookup under --offline"
  fi
  outside="$( { grep -oE "Dialing outbound peer [^ ]+|Requesting parent share [0-9a-f]+ from [^ ]+" "$f" || true; } \
              | { grep -vE " (127\.0\.0\.1|\[::1\]|::1):[0-9]+$" || true; } )"
  [ -z "$outside" ] || fail "$name dialed or asked a sharechain address other than 127.0.0.1: $(echo "$outside" | head -3 | tr '\n' ' ')"
done
echo "[dgb-smoke] no seed lookup and no non-loopback dial on either node"

# A late crash must still red.
sleep 5
alive "$NODE_PID" || fail "c2pool-dgb exited before end of smoke window"
alive "$SERVER_PID" || fail "the fixture server exited before end of smoke window"

echo "[dgb-smoke] PASS — offline daemonless boot (both up, offline, /node_info 200) and a $received-share download from the loopback fixture server"
exit 0
