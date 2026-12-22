#!/bin/bash
# dl360-ct-supervise.sh — runs on the supervising machine (gh is authenticated there), so no
# GitHub token ever lands on the build host. One loop per slot: mint a
# single-use JIT runner config, pipe it over ssh into one ephemeral container,
# wait for that job to end, repeat. Nothing here survives a reboot of either
# host (no restart policy, no enabled unit): starting is always a manual act.
#
#   dl360-ct-supervise.sh start N     launch slots 1..N (systemd-run --user, transient)
#   dl360-ct-supervise.sh stop        stop all slot loops, then the containers
#   dl360-ct-supervise.sh loop K      (internal) the loop for slot K
set -uo pipefail
REPO="frstrtr/c2pool"
# The build host: an ssh alias (or user@host) configured on the supervising
# machine, e.g. a ~/.ssh/config entry with the key and host-key alias.
: "${CT_HOST:?set CT_HOST to the build host ssh alias}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30 "$CT_HOST")
STOPFILE="$HOME/.cache/dl360-ct.stop"
LABELS=(self-hosted Linux X64 c2pool-build)

mint_jit() {  # $1 = runner name; prints ONLY the encoded JIT config (to a pipe, never a terminal)
  local args=(-X POST "repos/$REPO/actions/runners/generate-jitconfig"
              -f "name=$1" -F runner_group_id=1 -f work_folder=_work)
  local l; for l in "${LABELS[@]}"; do args+=(-f "labels[]=$l"); done
  gh api "${args[@]}" --jq .encoded_jit_config 2>/dev/null
}
drop_stale() {  # an earlier registration of this name (container died before a job) blocks a new one
  local id; id=$(gh api "repos/$REPO/actions/runners?per_page=100" \
                   --jq ".runners[] | select(.name==\"$1\" and .status==\"offline\") | .id" 2>/dev/null)
  [ -n "$id" ] && gh api -X DELETE "repos/$REPO/actions/runners/$id" >/dev/null 2>&1
}

case "${1:-}" in
  start)
    n="${2:?slot count}"; rm -f "$STOPFILE"
    for k in $(seq 1 "$n"); do
      XDG_RUNTIME_DIR="/run/user/$(id -u)" systemd-run --user --unit "dl360-ct-slot-$k" \
        --property=Restart=no --setenv=CT_HOST="$CT_HOST" "$(readlink -f "$0")" loop "$k"
    done ;;
  stop)
    touch "$STOPFILE"
    XDG_RUNTIME_DIR="/run/user/$(id -u)" systemctl --user stop 'dl360-ct-slot-*' 2>/dev/null
    "${SSH[@]}" '~/dl360-ct/dl360-ct.sh stop' ;;
  loop)
    k="${2:?slot}"; name="dl360-ct-$k"
    while [ ! -e "$STOPFILE" ]; do
      jit=$(mint_jit "$name")
      if [ -z "$jit" ]; then drop_stale "$name"; sleep 30; continue; fi
      printf '%s\n' "$jit" | "${SSH[@]}" "~/dl360-ct/dl360-ct.sh run-slot $k" >/dev/null 2>&1
      rc=$?; unset jit
      echo "$(date -u +%FT%TZ) slot $k: container exited rc=$rc"
      sleep 5
    done ;;
  *) sed -n '2,12p' "$0"; exit 64 ;;
esac
