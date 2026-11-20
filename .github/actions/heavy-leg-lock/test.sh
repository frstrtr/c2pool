#!/usr/bin/env bash
# ============================================================================
# Honesty gate for the per-host heavy-leg reap-guard.
#
# Drives the ACTUAL shipped acquire.sh (the composite action every heavy-leg
# lock in build.yml and codeql-analysis.yml calls) in isolation via the
# HEAVY_LEG_* env overrides, proving the reap is load-bearing across ALL
# HEAVY_LEG_SLOTS concurrent slots (not just one):
#
#   FIXED  (HEAVY_LEG_SWEEP=1): EVERY slot is saturated with an orphaned holder
#          whose owning job is already dead -> all are REAPED at acquire -> a
#          free slot opens -> the lock is acquired -> exit 0 (GREEN).
#   LEAKED (HEAVY_LEG_SWEEP=0): the same orphans are NOT swept -> every slot
#          stays busy -> acquire times out at the -w budget -> exit 1 (RED).
#
# If restoring the leak did NOT turn it red the test FAILS: that would mean the
# guard acquired despite live orphans on every slot -- a hollow sweep. Saturating
# all SLOTS is what keeps this load-bearing under the multi-slot semaphore: a
# single free slot would let acquire pass without reaping anything.
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
STEP="Acquire per-host heavy-leg lock (reap-guard)"
SLOTS="${SLOTS:-2}"   # must match the guard's production HEAVY_LEG_SLOTS default

TMP="$(mktemp -d)"
cleanup() {
  [ "${BASHPID:-$$}" = "$$" ] || return 0   # never run inside a $(...) subshell
  for lk in "$TMP"/case*.lock.*; do
    [ -e "$lk" ] && fuser -k "$lk" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

ACQ_SH="$ROOT/.github/actions/heavy-leg-lock/acquire.sh"
[ -s "$ACQ_SH" ] || { echo "FATAL: missing $ACQ_SH"; exit 2; }

# --- CASE 0: the RAM lock really is ONE shared lock --------------------------
# linux-asan (build.yml) and CodeQL c-cpp (codeql-analysis.yml) must call the
# action with the SAME lock-file, holder-file, slots and mem-gb-per-slot, and
# neither may carry an inline copy of the script again (that drift is how CodeQL
# ended up on the build-host lock while the comments claimed a shared flock).
echo "### CASE 0  RAM lock callers agree (pyyaml)"
if python3 - "$ROOT" "$STEP" <<'PY'
import sys, yaml
root, step = sys.argv[1], sys.argv[2]
want = "/tmp/c2pool-heavy-leg.lock"
seen, bad = {}, []
for wf in ("build.yml", "codeql-analysis.yml"):
    doc = yaml.safe_load(open(f"{root}/.github/workflows/{wf}"))
    for jn, job in (doc.get("jobs") or {}).items():
        for s in (job.get("steps") or []):
            if s.get("name") == step and "run" in s:
                bad.append(f"{wf}:{jn} has an inline run: copy of the lock")
            if s.get("uses") != "./.github/actions/heavy-leg-lock":
                continue
            w = s.get("with") or {}
            if w.get("lock-file", want) != want:
                continue
            key = tuple(str(w.get(k, "")) for k in ("holder-file", "slots", "mem-gb-per-slot"))
            seen.setdefault(key, []).append(f"{wf}:{jn}")
callers = [c for v in seen.values() for c in v]
for wf in ("build.yml", "codeql-analysis.yml"):
    if not any(c.startswith(wf) for c in callers):
        bad.append(f"no {want} caller in {wf}")
if len(seen) > 1:
    bad.append(f"callers disagree on (holder-file, slots, mem-gb-per-slot): {seen}")
for b in bad:
    print("  " + b)
print(f"  callers: {seen}")
raise SystemExit(1 if bad else 0)
PY
then
  CASE0=ok
else
  CASE0=bad
fi

# Plant a holder whose owning job is already dead on ONE slot: a marker pointing
# at a worker PID that no longer exists (exactly what a host-reaped job leaves).
# Single process (exec sleep) holding the exclusive flock, so a kill of it frees
# the slot at once -- same shape as the old `exec sleep 14400` holder.
plant_orphan() {  # $1 slot-lockpath  $2 slot-markerpath
  local lock="$1" marker="$2"
  ( exit 0 ) & local deadworker=$!
  wait "$deadworker" 2>/dev/null || true
  setsid bash -c 'exec 9>"'"$lock"'"; flock -x 9 || exit 1; exec sleep 300' \
    </dev/null >/dev/null 2>&1 &
  local orphan=$!
  printf '%s %s\n' "$orphan" "$deadworker" > "$marker"
  local i
  for ((i=0;i<100;i++)); do
    flock -n -x "$lock" -c true 2>/dev/null || return 0   # held -> orphan is up
    sleep 0.1
  done
  echo "FATAL: orphan never took the lock $lock"; return 1
}

# Saturate every slot: ${base}.1 .. ${base}.SLOTS with a dead-owner orphan each.
saturate() {  # $1 lock-base  $2 marker-base
  local s
  for ((s=1;s<=SLOTS;s++)); do
    plant_orphan "$1.$s" "$2.$s" || return 1
  done
}

run_guard() {  # $1 sweep(0/1)  $2 wait(s)  $3 lock-base  $4 marker-base
  HEAVY_LEG_LOCK="$3" HEAVY_LEG_HOLDERFILE="$4" \
  HEAVY_LEG_WAIT="$2" HEAVY_LEG_TTL=3 HEAVY_LEG_SWEEP="$1" HEAVY_LEG_SLOTS="$SLOTS" \
  RUNNER_NAME="honesty-test" GITHUB_ENV="$TMP/genv" \
  bash "$ACQ_SH"
}

reap() {  # $1 lock-base  $2 marker-base
  local s
  for ((s=1;s<=SLOTS;s++)); do
    [ -f "$2.$s" ] && awk '{print $1}' "$2.$s" | xargs -r kill 2>/dev/null || true
    fuser -k "$1.$s" 2>/dev/null || true
  done
  sleep 0.3 || true
}

fail=0
npass=0
nfail=0
ok()  { echo "-> PASS: $*"; npass=$((npass+1)); }
bad() { echo "-> FAIL: $*"; nfail=$((nfail+1)); fail=1; }
[ "$CASE0" = ok ] && ok "CASE 0: linux-asan and CodeQL share one RAM lock config" \
  || bad "CASE 0: RAM lock callers diverge (see above)"

# Never consult the real ~/.config/c2pool-ci of whoever runs this: every case
# below reads its slot override from a sandbox dir (empty unless a case plants one).
export HEAVY_LEG_CONFIG_DIR="$TMP/cfg-none"
mkdir -p "$HEAVY_LEG_CONFIG_DIR"

echo; echo "### CASE 1  FIXED (sweep on): all $SLOTS slots saturated -> orphans reaped -> GREEN"
L1="$TMP/case1.lock"; H1="$TMP/case1.holder"
saturate "$L1" "$H1" || exit 1
if run_guard 1 20 "$L1" "$H1"; then
  ok "guard reaped the stale holders on every slot and acquired the lock"
else
  bad "guard did NOT recover from reapable orphans saturating all slots"
fi
reap "$L1" "$H1"

echo; echo "### CASE 2  LEAKED (sweep off): same saturation must block -> RED"
L2="$TMP/case2.lock"; H2="$TMP/case2.holder"
saturate "$L2" "$H2" || exit 1
if run_guard 0 5 "$L2" "$H2"; then
  bad "guard acquired despite live orphans on every slot -- sweep is not load-bearing (hollow)"
else
  ok "orphans blocked every slot and acquire failed red, as it must without the sweep"
fi
reap "$L2" "$H2"

echo; echo "### SLOTS=1 disk semaphore (same acquire.sh)"
# Gate it at SLOTS=1 (its production slot count) so a hollow sweep there is caught too,
# and prove the holder-env override lands the pid under the requested var name.
ACQ2="$ACQ_SH"
run_disk() {  # $1 sweep(0/1)  $2 wait(s)  $3 lock-base  $4 marker-base
  HEAVY_LEG_LOCK="$3" HEAVY_LEG_HOLDERFILE="$4" \
  HEAVY_LEG_WAIT="$2" HEAVY_LEG_TTL=3 HEAVY_LEG_SWEEP="$1" HEAVY_LEG_SLOTS=1 \
  HEAVY_LEG_HOLDER_ENV=HEAVY_DISK_LOCK_HOLDER \
  RUNNER_NAME="honesty-test-disk" GITHUB_ENV="$TMP/genv-disk" \
  bash "$ACQ2"
}
disk_reap() {  # $1 marker  $2 lock
  [ -f "$1" ] && awk '{print $1}' "$1" | xargs -r kill 2>/dev/null || true
  fuser -k "$2" 2>/dev/null || true
  sleep 0.3 || true
}

echo; echo "### CASE 3  DISK FIXED (sweep on, SLOTS=1): sole slot saturated -> reaped -> GREEN"
L3="$TMP/case3.lock"; H3="$TMP/case3.holder"
SLOTS=1 plant_orphan "$L3.1" "$H3.1" || exit 1
rm -f "$TMP/genv-disk"
if run_disk 1 20 "$L3" "$H3"; then
  ok "disk semaphore reaped the stale holder and acquired slot 1"
  if grep -q ^HEAVY_DISK_LOCK_HOLDER= "$TMP/genv-disk" 2>/dev/null; then
    ok "holder pid exported under HEAVY_DISK_LOCK_HOLDER"
  else
    bad "holder-env override did not export HEAVY_DISK_LOCK_HOLDER"
  fi
else
  bad "disk semaphore did NOT recover from a reapable orphan on its sole slot"
fi
disk_reap "$H3.1" "$L3.1"

echo; echo "### CASE 4  DISK LEAKED (sweep off, SLOTS=1): saturation must block -> RED"
L4="$TMP/case4.lock"; H4="$TMP/case4.holder"
SLOTS=1 plant_orphan "$L4.1" "$H4.1" || exit 1
if run_disk 0 5 "$L4" "$H4"; then
  bad "disk semaphore acquired despite a live orphan on its sole slot -- hollow sweep"
else
  ok "orphan blocked the sole slot and acquire failed red without the sweep"
fi
disk_reap "$H4.1" "$L4.1"

# ----------------------------------------------------------------------------
# Per-host slot-count override (${HOME}/.config/c2pool-ci/<lock basename>.slots).
# Every case below drives the composite acquire.sh with the disk semaphore's
# production input (slots=1) and proves the slot count BEHAVIOURALLY: how many
# holders get in concurrently, and that the next one waits.
# ----------------------------------------------------------------------------
# $1 lock-base  $2 marker-base  $3 wait(s)  $4 GITHUB_ENV file ; extra env via caller
run_slot() {
  HEAVY_LEG_LOCK="$1" HEAVY_LEG_HOLDERFILE="$2" \
  HEAVY_LEG_WAIT="$3" HEAVY_LEG_TTL=90 HEAVY_LEG_SWEEP=1 HEAVY_LEG_SLOTS=1 \
  RUNNER_NAME="honesty-test-override" GITHUB_ENV="$4" \
  bash "$ACQ2"
}
holder_of() { sed -n 's/^HEAVY_LEG_LOCK_HOLDER=//p' "$1" 2>/dev/null | tail -1; }
drop() {  # $1 GITHUB_ENV file of the holder to release
  local h; h="$(holder_of "$1")"
  [ -n "$h" ] && kill "$h" 2>/dev/null || true
  sleep 0.5 || true
}
drop_all() {  # $1 lock-base
  local lk
  for lk in "$1".*; do [ -e "$lk" ] && fuser -k "$lk" >/dev/null 2>&1 || true; done
  sleep 0.3 || true
}

echo; echo "### CASE 5  OVERRIDE ABSENT: no file for this lock -> input slots=1, a 2nd holder waits"
L5="$TMP/case5.lock"; H5="$TMP/case5.holder"; C5="$TMP/cfg5"
mkdir -p "$C5"
# A file for a DIFFERENT lock basename must not leak onto this one.
echo 3 > "$C5/c2pool-heavy-leg.lock.slots"
if HEAVY_LEG_CONFIG_DIR="$C5" run_slot "$L5" "$H5" 10 "$TMP/g5a" > "$TMP/c5a.log" 2>&1; then
  ok "CASE 5: first holder acquired"
else
  bad "CASE 5: first holder failed to acquire"
fi
grep -q "slots=1 (source: action input)" "$TMP/c5a.log" \
  && ok "CASE 5: logs slots=1 from the action input" || bad "CASE 5: source line missing/wrong: $(grep slots= "$TMP/c5a.log")"
if HEAVY_LEG_CONFIG_DIR="$C5" run_slot "$L5" "$H5" 3 "$TMP/g5b" > "$TMP/c5b.log" 2>&1; then
  bad "CASE 5: a 2nd holder got in with no override -- slot count is not 1"
else
  ok "CASE 5: 2nd holder blocked (1 slot), exactly as today"
fi
drop_all "$L5"

echo; echo "### CASE 6  OVERRIDE=2 at \${HOME}/.config/c2pool-ci: two holders run concurrently, a third waits"
L6="$TMP/case6.lock"; H6="$TMP/case6.holder"; HOME6="$TMP/home6"
mkdir -p "$HOME6/.config/c2pool-ci"
printf '# two ASan build trees fit this host\n2\n' > "$HOME6/.config/c2pool-ci/case6.lock.slots"
# Production path: no HEAVY_LEG_CONFIG_DIR, lookup derives from $HOME.
run6() { ( unset HEAVY_LEG_CONFIG_DIR; HOME="$HOME6" run_slot "$@" ); }
if run6 "$L6" "$H6" 10 "$TMP/g6a" > "$TMP/c6a.log" 2>&1; then ok "CASE 6: holder A acquired"; else bad "CASE 6: holder A failed"; fi
if run6 "$L6" "$H6" 10 "$TMP/g6b" > "$TMP/c6b.log" 2>&1; then ok "CASE 6: holder B acquired concurrently with A"; else bad "CASE 6: holder B blocked -- override not honoured"; fi
grep -q "slots=2 (source: host override $HOME6/.config/c2pool-ci/case6.lock.slots)" "$TMP/c6a.log" \
  && ok "CASE 6: logs slots=2 from the host override file" || bad "CASE 6: source line missing/wrong: $(grep slots= "$TMP/c6a.log")"
grep -q "slot 1/2" "$TMP/c6a.log" && grep -q "slot 2/2" "$TMP/c6b.log" \
  && ok "CASE 6: A and B hold distinct slots 1/2 and 2/2" || bad "CASE 6: unexpected slot numbers: $(grep -h acquired "$TMP/c6a.log" "$TMP/c6b.log")"
run6 "$L6" "$H6" 30 "$TMP/g6c" > "$TMP/c6c.log" 2>&1 &
C6PID=$!
sleep 5
if kill -0 "$C6PID" 2>/dev/null && ! grep -q "lock acquired" "$TMP/c6c.log"; then
  ok "CASE 6: third holder C is WAITING while both slots are held"
else
  bad "CASE 6: third holder C did not wait: $(cat "$TMP/c6c.log")"
fi
drop "$TMP/g6a"   # free A's slot -> C must now get in (it waits, it is not failed)
if wait "$C6PID"; then
  ok "CASE 6: C acquired as soon as A released ($(grep -o 'slot [0-9]*/[0-9]*' "$TMP/c6c.log"))"
else
  bad "CASE 6: C failed after a slot was freed: $(tail -3 "$TMP/c6c.log")"
fi
drop_all "$L6"

echo; echo "### CASE 7  OVERRIDE INVALID: falls back to input slots=1 with a warning"
n7=0
for v in abc 0 -1 1.5 99 007 ''; do
  n7=$((n7+1))
  L7="$TMP/case7-$n7.lock"; H7="$TMP/case7-$n7.holder"; C7="$TMP/cfg7-$n7"
  mkdir -p "$C7"; printf '%s\n' "$v" > "$C7/case7-$n7.lock.slots"
  if HEAVY_LEG_CONFIG_DIR="$C7" run_slot "$L7" "$H7" 10 "$TMP/g7a-$n7" > "$TMP/c7a-$n7.log" 2>&1 \
     && grep -q "::warning::heavy-leg lock: ignoring host slot override" "$TMP/c7a-$n7.log" \
     && grep -q "slots=1 (source: action input)" "$TMP/c7a-$n7.log"; then
    ok "CASE 7: value '$v' ignored with a warning, input slots=1 used"
  else
    bad "CASE 7: value '$v' not handled: $(cat "$TMP/c7a-$n7.log")"
  fi
  if [ "$v" = abc ]; then
    if HEAVY_LEG_CONFIG_DIR="$C7" run_slot "$L7" "$H7" 3 "$TMP/g7b-$n7" > "$TMP/c7b-$n7.log" 2>&1; then
      bad "CASE 7: 2nd holder got in under an invalid override -- fallback is not 1 slot"
    else
      ok "CASE 7: 2nd holder blocked under invalid override (fallback really is 1 slot)"
    fi
  fi
  drop_all "$L7"
done

# ----------------------------------------------------------------------------
# Host-RAM clamp (mem-gb-per-slot). Driven at the RAM lock's production inputs
# (slots=2, 20 GB/slot) against a faked MemTotal, proven BEHAVIOURALLY.
# ----------------------------------------------------------------------------
run_mem() {  # $1 lock-base $2 marker-base $3 wait(s) $4 GITHUB_ENV $5 MemTotal kB $6 GB/slot
  HEAVY_LEG_LOCK="$1" HEAVY_LEG_HOLDERFILE="$2" \
  HEAVY_LEG_WAIT="$3" HEAVY_LEG_TTL=90 HEAVY_LEG_SWEEP=1 HEAVY_LEG_SLOTS=2 \
  HEAVY_LEG_MEMTOTAL_KB="$5" HEAVY_LEG_MEM_GB_PER_SLOT="$6" \
  RUNNER_NAME="honesty-test-mem" GITHUB_ENV="$4" \
  bash "$ACQ_SH"
}
KB31=$((31*1024*1024)); KB62=$((62*1024*1024)); KB8=$((8*1024*1024))

echo; echo "### CASE 8  RAM CLAMP 31G @20G/slot: slots=2 clamped to 1, a 2nd holder waits"
L8="$TMP/case8.lock"; H8="$TMP/case8.holder"
if run_mem "$L8" "$H8" 10 "$TMP/g8a" "$KB31" 20 > "$TMP/c8a.log" 2>&1; then ok "CASE 8: first holder acquired"; else bad "CASE 8: first holder failed"; fi
grep -q "memory cap 1 slot(s)" "$TMP/c8a.log" && grep -q "slots=1 (source: action input, clamped by host RAM)" "$TMP/c8a.log" \
  && ok "CASE 8: logs the 1-slot RAM clamp" || bad "CASE 8: clamp lines missing: $(grep -h 'heavy-leg' "$TMP/c8a.log")"
if run_mem "$L8" "$H8" 3 "$TMP/g8b" "$KB31" 20 > "$TMP/c8b.log" 2>&1; then
  bad "CASE 8: 2nd holder got in on a 31G host -- RAM clamp is not load-bearing"
else
  ok "CASE 8: 2nd holder blocked (31G holds one 20G leg)"
fi
drop_all "$L8"

echo; echo "### CASE 9  RAM CLAMP 62G @20G/slot (VM905): no-op, two holders run concurrently"
L9="$TMP/case9.lock"; H9="$TMP/case9.holder"
if run_mem "$L9" "$H9" 10 "$TMP/g9a" "$KB62" 20 > "$TMP/c9a.log" 2>&1 \
   && run_mem "$L9" "$H9" 10 "$TMP/g9b" "$KB62" 20 > "$TMP/c9b.log" 2>&1; then
  ok "CASE 9: A and B both acquired"
else
  bad "CASE 9: a holder was blocked on 62G: $(tail -2 "$TMP/c9b.log")"
fi
grep -q "memory cap 3 slot(s)" "$TMP/c9a.log" && grep -q "slots=2 (source: action input)$" "$TMP/c9a.log" \
  && ok "CASE 9: cap 3 >= slots 2, input kept" || bad "CASE 9: wrong clamp lines: $(grep -h 'heavy-leg' "$TMP/c9a.log")"
drop_all "$L9"

echo; echo "### CASE 10 RAM CLAMP OFF (mem-gb-per-slot=0, the default): 8G host keeps slots=2"
L10="$TMP/case10.lock"; H10="$TMP/case10.holder"
if run_mem "$L10" "$H10" 10 "$TMP/g10a" "$KB8" 0 > "$TMP/c10a.log" 2>&1 \
   && run_mem "$L10" "$H10" 10 "$TMP/g10b" "$KB8" 0 > "$TMP/c10b.log" 2>&1 \
   && ! grep -q "memory cap" "$TMP/c10a.log"; then
  ok "CASE 10: clamp disabled at 0 -- disk semaphore behaviour unchanged"
else
  bad "CASE 10: clamp fired or a holder blocked with mem-gb-per-slot=0"
fi
drop_all "$L10"

echo; echo "### CASE 11 RAM CLAMP beats a host override: override 3 on 31G still yields 1 slot"
L11="$TMP/case11.lock"; H11="$TMP/case11.holder"; C11="$TMP/cfg11"
mkdir -p "$C11"; echo 3 > "$C11/case11.lock.slots"
if HEAVY_LEG_CONFIG_DIR="$C11" run_mem "$L11" "$H11" 10 "$TMP/g11a" "$KB31" 20 > "$TMP/c11a.log" 2>&1 \
   && grep -q "slots=1 (source: host override $C11/case11.lock.slots, clamped by host RAM)" "$TMP/c11a.log"; then
  ok "CASE 11: override lowered by the RAM clamp to 1"
else
  bad "CASE 11: override escaped the RAM clamp: $(grep -h 'heavy-leg' "$TMP/c11a.log")"
fi
drop_all "$L11"

# ----------------------------------------------------------------------------
# CASE 12: the release steps. linux-asan and CodeQL c-cpp must release EVERY
# lock they take (RAM heavy-leg AND heavy-disk) in an if: always() step that
# runs after Prune runner workspace, all with one shared body, and that body
# must log "released <lock>, holder <pid>" only once the holder is gone. The
# ACTUAL run: body from the workflows runs here against a real acquire.sh holder.
# ----------------------------------------------------------------------------
echo; echo "### CASE 12 RELEASE: linux-asan/CodeQL release every lock they take, by name"
REL_BODY="$TMP/release-body.sh"
if python3 - "$ROOT" "$REL_BODY" > "$TMP/c12-manifest" <<'PY'
import sys, yaml
root, out = sys.argv[1], sys.argv[2]
DEF = (("lock-file", "/tmp/c2pool-heavy-leg.lock"),
       ("holder-file", "/tmp/c2pool-heavy-leg.holder"),
       ("holder-env", "HEAVY_LEG_LOCK_HOLDER"))
RK = ("RELEASE_LOCK", "RELEASE_HOLDERFILE", "RELEASE_HOLDER_ENV")
legs = (("build.yml", "linux-asan"), ("codeql-analysis.yml", "analyze"))
bad, bodies, configs = [], set(), []
for wf, jn in legs:
    steps = yaml.safe_load(open(f"{root}/.github/workflows/{wf}"))["jobs"][jn]["steps"]
    names = [s.get("name") for s in steps]
    if "Prune runner workspace" not in names:
        bad.append(f"{wf}:{jn} has no Prune runner workspace step"); continue
    prune = names.index("Prune runner workspace")
    for i, s in enumerate(steps):
        if s.get("uses") != "./.github/actions/heavy-leg-lock":
            continue
        w = s.get("with") or {}
        want = tuple(str(w.get(k, d)) for k, d in DEF)
        rel = [j for j, r in enumerate(steps) if j > i
               and tuple(str((r.get("env") or {}).get(k, "")) for k in RK) == want]
        if len(rel) != 1:
            bad.append(f"{wf}:{jn} {want[0]}: {len(rel)} release steps, want 1"); continue
        r = steps[rel[0]]
        if "always()" not in str(r.get("if", "")):
            bad.append(f"{wf}:{jn} {want[0]}: release step is not if: always()")
        if rel[0] < prune:
            bad.append(f"{wf}:{jn} {want[0]}: release runs before Prune runner workspace")
        if r.get("shell") != "bash":
            bad.append(f"{wf}:{jn} {want[0]}: release step is not shell: bash")
        bodies.add(r.get("run", ""))
        if want not in configs:
            configs.append(want)
        print(f"  {wf}:{jn} takes {want[0]} -> released by '{r.get('name')}'", file=sys.stderr)
locks = {c[0] for c in configs}
for need in ("/tmp/c2pool-heavy-leg.lock", "/tmp/c2pool-heavy-disk.lock"):
    if need not in locks:
        bad.append(f"no lock-taking step for {need} found in the legs")
if len(bodies) != 1:
    bad.append(f"release bodies differ across steps ({len(bodies)} variants)")
for b in bad:
    print("  " + b, file=sys.stderr)
if bodies:
    open(out, "w").write(sorted(bodies)[0])
for c in configs:
    print("\t".join(c))
raise SystemExit(1 if bad else 0)
PY
then
  ok "CASE 12: every lock the two legs take has one always() release after the prune, one shared body"
else
  bad "CASE 12: release steps missing, misplaced or diverged (see above)"
fi
alive() { case "$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')" in ''|Z*) return 1 ;; esac; }
run_release() {  # $1 lock-base $2 marker-base $3 holder-env name $4 holder pid
  env RELEASE_LOCK="$1" RELEASE_HOLDERFILE="$2" RELEASE_HOLDER_ENV="$3" "$3=$4" \
    bash -eo pipefail "$REL_BODY"
}
n12=0
if [ -s "$REL_BODY" ]; then
  while IFS="$(printf '\t')" read -r _lk _hf _ev; do
    n12=$((n12+1))
    L12="$TMP/case12-$n12.lock"; H12="$TMP/case12-$n12.holder"; G12="$TMP/g12-$n12"
    rm -f "$G12"
    if ! HEAVY_LEG_LOCK="$L12" HEAVY_LEG_HOLDERFILE="$H12" HEAVY_LEG_WAIT=10 HEAVY_LEG_TTL=90 \
         HEAVY_LEG_SWEEP=1 HEAVY_LEG_SLOTS=1 HEAVY_LEG_HOLDER_ENV="$_ev" \
         RUNNER_NAME="honesty-test-release" GITHUB_ENV="$G12" bash "$ACQ_SH" > "$TMP/c12a-$n12.log" 2>&1; then
      bad "CASE 12 ($_lk): acquire failed: $(tail -1 "$TMP/c12a-$n12.log")"; continue
    fi
    p12="$(sed -n "s/^${_ev}=//p" "$G12" | tail -1)"
    out12="$(run_release "$L12" "$H12" "$_ev" "$p12" 2>&1)" || { bad "CASE 12 ($_lk): release body exited non-zero: $out12"; continue; }
    if printf '%s\n' "$out12" | grep -qxF "released $L12, holder $p12" \
       && ! alive "$p12" && [ ! -e "$H12.1" ] && flock -n "$L12.1" -c true; then
      ok "CASE 12 ($_lk via $_ev): logged 'released <lock>, holder $p12'; holder gone, marker gone, slot free"
    else
      bad "CASE 12 ($_lk via $_ev): release did not free and name the lock: $out12"
      [ -n "$p12" ] && kill "$p12" 2>/dev/null || true
    fi
    out12="$(run_release "$L12" "$H12" "$_ev" "$p12" 2>&1)" || true
    printf '%s\n' "$out12" | grep -qxF "released $L12, holder $p12 (holder had already exited)" \
      && ok "CASE 12 ($_lk): a second release says the holder had already exited" \
      || bad "CASE 12 ($_lk): second release mislabelled: $out12"
    drop_all "$L12"
  done < "$TMP/c12-manifest"
  out12="$(run_release "$TMP/case12-none.lock" "$TMP/case12-none.holder" HEAVY_LEG_LOCK_HOLDER "" 2>&1)" \
    && printf '%s\n' "$out12" | grep -qxF "no $TMP/case12-none.lock holder recorded in this job, nothing to release" \
    && ok "CASE 12: a job that never took the lock releases nothing and stays green" \
    || bad "CASE 12: no-holder release failed or claimed a release: $out12"
fi
[ "$n12" -ge 2 ] || bad "CASE 12: exercised $n12 lock config(s), want at least 2 (RAM + disk)"

# ----------------------------------------------------------------------------
# CASE 13: CodeQL c-cpp is a long leg on the VM905 build-host semaphore too
# (option (i)). It must take the build-host lock with the SAME slots as the
# build.yml long legs, under its own holder-env, AFTER the RAM lock; release it
# BEFORE the RAM lock; and no job anywhere may take the two in the other order
# (that is the only way the two semaphores could deadlock). Then the ACTUAL
# acquire.sh takes both in one job env and the shared release body frees both.
# ----------------------------------------------------------------------------
echo; echo "### CASE 13 DUAL LOCK: CodeQL takes RAM then build-host (long leg), releases both"
if python3 - "$ROOT" <<'PY2'
import sys, yaml
root = sys.argv[1]
RAM, BLD = "/tmp/c2pool-heavy-leg.lock", "/tmp/c2pool-build-heavy-leg.lock"
LONG = ("linux", "coin-bch", "coin-dgb-auxdoge", "linux-dash-bls")
bad, long_slots = [], set()
def acq(steps):
    out = {}
    for i, s in enumerate(steps):
        if s.get("uses") == "./.github/actions/heavy-leg-lock":
            w = s.get("with") or {}
            out[str(w.get("lock-file", RAM))] = (i, w)
    return out
def rel(steps, lock):
    return [i for i, s in enumerate(steps) if str((s.get("env") or {}).get("RELEASE_LOCK", "")) == lock]
for wf in ("build.yml", "codeql-analysis.yml"):
    for jn, job in (yaml.safe_load(open(f"{root}/.github/workflows/{wf}"))["jobs"] or {}).items():
        a = acq(job.get("steps") or [])
        if wf == "build.yml" and jn in LONG and BLD in a:
            long_slots.add(str(a[BLD][1].get("slots", "")))
        if RAM in a and BLD in a and a[BLD][0] < a[RAM][0]:
            bad.append(f"{wf}:{jn} takes the build-host lock BEFORE the RAM lock (deadlock order)")
steps = yaml.safe_load(open(f"{root}/.github/workflows/codeql-analysis.yml"))["jobs"]["analyze"]["steps"]
a = acq(steps)
if BLD not in a:
    bad.append("codeql-analysis.yml:analyze does not take the VM905 build-host lock")
elif RAM not in a:
    bad.append("codeql-analysis.yml:analyze does not take the RAM lock")
else:
    (ri, rw), (bi, bw) = a[RAM], a[BLD]
    if len(long_slots) != 1 or str(bw.get("slots", "")) not in long_slots:
        bad.append(f"CodeQL build-host slots {bw.get('slots')!r} != build.yml long legs {sorted(long_slots)}")
    if str(bw.get("holder-env", "HEAVY_LEG_LOCK_HOLDER")) == str(rw.get("holder-env", "HEAVY_LEG_LOCK_HOLDER")):
        bad.append("CodeQL RAM and build-host locks share a holder-env (one pid would overwrite the other)")
    if str(bw.get("if", "")) != str(rw.get("if", "")):
        bad.append("CodeQL build-host acquire is gated differently from the RAM acquire")
    rr, rb = rel(steps, RAM), rel(steps, BLD)
    if len(rr) != 1 or len(rb) != 1:
        bad.append(f"CodeQL release steps: RAM {len(rr)}, build-host {len(rb)}, want 1 each")
    elif rb[0] > rr[0]:
        bad.append("CodeQL releases the RAM lock before the build-host lock (want reverse of acquire order)")
    print(f"  analyze: RAM step {ri}, build-host step {bi} slots {bw.get('slots')} via {bw.get('holder-env')}; long-leg slots {sorted(long_slots)}", file=sys.stderr)
for b in bad:
    print("  " + b, file=sys.stderr)
raise SystemExit(1 if bad else 0)
PY2
then
  ok "CASE 13: CodeQL takes RAM then build-host (long-leg slots, own holder-env), releases in reverse; no job takes them build-host first"
else
  bad "CASE 13: dual-lock wiring missing or out of order (see above)"
fi
G13="$TMP/g13"; rm -f "$G13"
L13R="$TMP/case13-ram.lock"; H13R="$TMP/case13-ram.holder"
L13B="$TMP/case13-bld.lock"; H13B="$TMP/case13-bld.holder"
if HEAVY_LEG_LOCK="$L13R" HEAVY_LEG_HOLDERFILE="$H13R" HEAVY_LEG_WAIT=10 HEAVY_LEG_TTL=90 HEAVY_LEG_SWEEP=1 \
     HEAVY_LEG_SLOTS=1 HEAVY_LEG_HOLDER_ENV=HEAVY_LEG_LOCK_HOLDER RUNNER_NAME="honesty-test-dual" \
     GITHUB_ENV="$G13" bash "$ACQ_SH" > "$TMP/c13r.log" 2>&1 \
   && HEAVY_LEG_LOCK="$L13B" HEAVY_LEG_HOLDERFILE="$H13B" HEAVY_LEG_WAIT=10 HEAVY_LEG_TTL=90 HEAVY_LEG_SWEEP=1 \
     HEAVY_LEG_SLOTS=1 HEAVY_LEG_HOLDER_ENV=BUILD_HEAVY_LEG_LOCK_HOLDER RUNNER_NAME="honesty-test-dual" \
     GITHUB_ENV="$G13" bash "$ACQ_SH" > "$TMP/c13b.log" 2>&1; then
  pr13="$(sed -n "s/^HEAVY_LEG_LOCK_HOLDER=//p" "$G13" | tail -1)"
  pb13="$(sed -n "s/^BUILD_HEAVY_LEG_LOCK_HOLDER=//p" "$G13" | tail -1)"
  if [ -n "$pr13" ] && [ -n "$pb13" ] && [ "$pr13" != "$pb13" ] && alive "$pr13" && alive "$pb13"; then
    ok "CASE 13: one job env holds both locks, two distinct live holders ($pr13 RAM, $pb13 build-host)"
  else
    bad "CASE 13: holder pids not both recorded/distinct/alive: RAM='$pr13' build='$pb13'"
  fi
  if [ -s "$REL_BODY" ]; then
    ob13="$(run_release "$L13B" "$H13B" BUILD_HEAVY_LEG_LOCK_HOLDER "$pb13" 2>&1)" || true
    or13="$(run_release "$L13R" "$H13R" HEAVY_LEG_LOCK_HOLDER "$pr13" 2>&1)" || true
    if printf '%s\n' "$ob13" | grep -qxF "released $L13B, holder $pb13" \
       && printf '%s\n' "$or13" | grep -qxF "released $L13R, holder $pr13" \
       && ! alive "$pb13" && ! alive "$pr13" \
       && flock -n "$L13B.1" -c true && flock -n "$L13R.1" -c true; then
      ok "CASE 13: shared release body frees build-host then RAM, each by name"
    else
      bad "CASE 13: dual release failed: build='$ob13' ram='$or13'"
    fi
  else
    bad "CASE 13: no release body extracted (CASE 12 failed)"
  fi
else
  bad "CASE 13: dual acquire failed: $(tail -1 "$TMP/c13r.log") / $(tail -1 "$TMP/c13b.log")"
fi
for _p in "${pr13:-}" "${pb13:-}"; do [ -n "$_p" ] && kill "$_p" 2>/dev/null || true; done
drop_all "$L13R"; drop_all "$L13B"

echo
echo "RESULT: ${npass} passed, ${nfail} failed"
if [ "$fail" = 0 ]; then
  echo "HONESTY GATE PASSED: perturb -> reaped -> green ; restore leak -> red ; slot override honoured/ignored as specified ; RAM clamp load-bearing ; RAM lock callers agree ; release steps free and name every lock ; CodeQL dual lock ordered"
else
  echo "HONESTY GATE FAILED"
fi
exit "$fail"
