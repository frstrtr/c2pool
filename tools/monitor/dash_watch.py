#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""dash_watch: c2pool-dash node watcher that pages on money loss only (#957).

Follows the node log and probes the node. Each event gets exactly one class:

  PAGE    money loss: a won block that reached no sink or was rejected, a
          found block orphaned, a payout sum mismatch in our coinbase, stale
          work served to attached miners, the node down. Sent to page_cmd at
          once. A steady fault (node down, stale work served, payout sum
          mismatch) pages once; the last two page again every hour they
          continue, with a count.
  NOTIFY  a block found or confirmed, the node back up, a latched fault
          stopped.
          Sent to notify_cmd at once. Never pages.
  INFO    per-share stratum rejects (REJECT low-diff, stale, duplicate), peer
          churn, ledger/status summaries, one won-block relay arm missing, a
          coin peer's reject of a block this node did not just find, other
          [error] lines. Counted, then reported to notify_cmd as a rate
          per hour every info_report_secs. Never pages.
  IGNORE  any other [Stratum] line. Ends the rule walk.

Rules are tried in table order; the first match wins. The rules match at the
start of the log message, after the [time][level] prefix. Every [Stratum]
message is INFO or IGNORE before a PAGE rule is tried. A consensus reject
reason (bad-cb-payee, ...) pages on the lines that report our block's
submit result; other lines that name one (gate refusals, cross-checks of
network blocks) do not page.

Usage:
  dash_watch.py scan [--config PATH] [--from-start] [--dry-run]
  dash_watch.py classify [FILE ...]

scan     one incremental pass (cron or a systemd timer). The first pass
         starts at the end of the log unless --from-start is given.
classify one JSON line per classified log line (stdin when no FILE).

Configuration: a JSON object in the file named by --config or
$C2POOL_WATCH_CONFIG. $C2POOL_WATCH_<KEY> (upper case) overrides a key.
  log_file          node log to follow (required for scan)
  state_file        watcher state (default ~/.c2pool-dash-watch-<label>.json)
  label             subject prefix (default c2pool-dash)
  page_cmd          PAGE delivery: argv list or shell-quoted string; called
                    with the subject appended as the last argument and the
                    body on stdin; exit 0 = delivered. Unset: stdout only.
  notify_cmd        same, for NOTIFY and the INFO summary
  info_report_secs  INFO summary period in seconds (default 3600)
  unit              systemd unit of the node; not active = PAGE node-down
  unit_scope        system | user (default system)
  listen_ports      TCP ports that must be listening (list or "7903,8999")
  log_stale_secs    log not written for this long = PAGE node-down (0 = off)

Exit status: 0 ok (also when another scan holds the lock: skipped);
1 a page was not delivered (kept, retried next scan); 2 configuration error.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time

PAGE, NOTIFY, INFO, IGNORE = "PAGE", "NOTIFY", "INFO", "IGNORE"

MAX_LINE = 400          # characters kept per log line in a message
MAX_CONTEXT = 6         # continuation lines kept after a matched line
MAX_PER_RULE = 6        # lines per rule in one message
MAX_PENDING = 50        # undelivered pages kept for retry (the newest)
FOUND_WINDOW = 3600     # s a BLOCK FOUND pow_hash stays matchable by a peer reject
LATCH_REPAGE = 3600     # s between pages of a latched fault that continues
LATCH_QUIET = 900       # s without a line before a latched fault counts as over
# Steady faults: page once, then hourly with a count. [compute_dash_payouts]
# sum mismatch repeats on every template build while it lasts.
LATCHED = ("stale-serve", "payout-mismatch")

# Log line prefix: "[HH:MM:SS.ffffff][level] " (src/core/log.cpp:97-110),
# the older "[date time] [0xthread] [level] " file form, or "[HH:MM:SS] ".
# std::cout lines carry no prefix.
_PREFIX = re.compile(
    r"(?:\[[^\]\[]*\d\d:\d\d:\d\d[^\]\[]*\]\s*)?"
    r"(?:\[0x[0-9a-fA-F]+\]\s*)?"
    r"(?:\[(?P<level>trace|debug|info|warning|error|fatal|critical)\]\s*)?")

# (rule, class, pattern) in match order. Each pattern is matched at the start
# of the message. The source line that emits each message is cited.
RULES = [
    # stratum_server.cpp:1994,2045,2076,2548,2630,2662,2690,2899,2936
    ("share-reject", INFO,
     r"\[Stratum\] (?:REJECT\b|REJECTED\b|Stale share\b|duplicate submit\b)"),
    ("stratum-other", IGNORE, r"\[Stratum\] "),
    # pool/node.hpp:112; impl/dash/node.cpp:1330,1347;
    # impl/dash/coin/p2p_client.hpp:4898,4929
    ("peer-churn", INFO,
     r"\[Pool\] (?:Peer \S+ disconnected:|Dialing outbound peer )"),
    ("peer-churn", INFO,
     r"\[[A-Z0-9-]+\] (?:connected to \S+ |peer \S+ disconnected after )"),
    # impl/dash/coin/mn_state_machine.hpp:1810,1969 (a network block checked
    # against the masternode state; the line names bad-cb-payee, no reject)
    ("mn-payee-desync", INFO, r"\[MNS-SM\] "),
    # c2pool/main_dash.cpp:694,12670; impl/dash/stratum/work_source.cpp:2067,3460
    ("ledger-summary", INFO,
     r"\[(?:BLOCK-LEDGER\] chain=|EMBED-STATUS\]|EMBED-CUMULATIVE\])"),
    # impl/dash/coin/serve_staleness.hpp:407-445, no miner attached
    ("stale-serve-idle", INFO, r"\[STALE-SERVE\] check=\S+ .*\bsessions=0(?!\d)"),
    # one won-block arm missing while the other still runs:
    # impl/dash/coin/won_block_dispatch.hpp:239,251,273
    ("relay-arm-degraded", INFO,
     r"\[EMB-DASH\] won-block(?: embedded P2P relay NOT sent"
     r"|: no embedded P2P sink|: no dashd submitblock backup arm wired)"),
    # A coin peer's reject of a block (impl/dash/coin/p2p_client.hpp:7029)
    # carries the peer's own hash. classify_lines() raises it to PAGE
    # block-rejected when hash= starts with the pow_hash of a BLOCK FOUND line
    # seen within FOUND_WINDOW seconds.
    ("peer-reject-block", INFO, r"\[[A-Z0-9-]+\] peer rejected block \("),
    # impl/dash/coin/p2p_client.hpp:3582 (the posted won-block send found no
    # handshaked peer; it is logged only for a won block);
    # impl/dash/stratum/work_source.cpp:3271,3274,3279;
    # c2pool/main_dash.cpp:4705,4711;
    # impl/dash/coin/won_block_dispatch.hpp:211,278,387,388
    ("block-not-broadcast", PAGE,
     r"(?:\[[A-Z0-9-]+\] no handshaked coin-network peer; cannot relay won block"
     r"|\[DASH-STRATUM-BLOCK\] (?:reached NEITHER sink"
     r"|WON BLOCK height=\d+ reached NEITHER"
     r"|no submit_block_fn wired|submit_block_fn threw)"
     r"|\[EMB-DASH\] (?:height-race )?won-block(?: [0-9a-f]{16})?"
     r" (?:reached NEITHER sink|-- no reconstructor wired))"),
    # impl/dash/stratum/work_source.cpp:3214; won_block_dispatch.hpp:205;
    # c2pool/main_dash.cpp:4675,1672; impl/dash/coin/rpc.cpp:553,565
    ("block-rejected", PAGE,
     r"(?:\[DASH-STRATUM-PAYEE-GUARD\] WON BLOCK LOCALLY REJECTED"
     r"|\[EMB-DASH\] height-race won-block: local dashd REJECTED"
     r"|\[ISLOCK-CONFLICT\] won block height="
     r"|submit_block_hex result: |Block submittal result: "
     r"|\[run\] submitblock REJECTED)"),
    # core/web_server.cpp:7423,7430
    ("block-orphaned", PAGE,
     r"(?:\s*---\s+BLOCK ORPHANED\b|\[Pool\] DEEP REORG .* now ORPHANED)"),
    # impl/dash/coinbase_builder.hpp:209
    ("payout-mismatch", PAGE, r"\[compute_dash_payouts\] sum mismatch"),
    # impl/dash/coin/serve_staleness.hpp:407-445 with miners attached. A
    # steady fault: latched (LATCHED below).
    ("stale-serve", PAGE, r"\[STALE-SERVE\] check="),
    # impl/dash/stratum/work_source.cpp:3113; core/web_server.cpp:7379-7382
    ("block-found", NOTIFY, r"\[DASH-STRATUM-BLOCK\] \*\*\* BLOCK FOUND \*\*\*"),
    ("block-confirmed", NOTIFY, r"\s*\+\+\+\s+(?:POOL )?BLOCK CONFIRMED\b"),
]
_RULES = [(name, cls, re.compile(pat)) for name, cls, pat in RULES]


def classify(line):
    """Return (class, rule) for one log line, or (None, None)."""
    line = line.rstrip("\r\n")
    m = _PREFIX.match(line)
    msg, level = line[m.end():], m.group("level")
    for name, cls, rx in _RULES:
        if rx.match(msg):
            return cls, name
    if level in ("error", "fatal", "critical"):
        return INFO, "log-error"
    return None, None


# The found line logs the first 16 hex digits (work_source.cpp:3115); a
# longer pow_hash is accepted and its first 16 digits are compared.
_POW_HASH = re.compile(r"\bpow_hash=([0-9a-f]{16,64})\b")
_REJECT_HASH = re.compile(r"\bhash=([0-9a-f]{64})\b")


def classify_lines(lines, found=None, now=0):
    """Classified events of a line sequence. Indented lines that follow a
    PAGE or NOTIFY line (multi-line log records) become its context.

    found maps the pow_hash prefix of each BLOCK FOUND line to the time it was
    seen (now); it is updated in place. A peer-reject-block line whose hash=
    starts with one of those prefixes is PAGE block-rejected."""
    if found is None:
        found = {}
    events, last = [], None
    for raw in lines:
        line = raw.rstrip("\r\n")
        cls, rule = classify(line)
        if rule == "block-found":
            m = _POW_HASH.search(line)
            if m:
                found[m.group(1)[:16]] = now
        elif rule == "peer-reject-block":
            m = _REJECT_HASH.search(line)
            if m and any(m.group(1).startswith(p) for p in found):
                cls, rule = PAGE, "block-rejected"
        if cls in (PAGE, NOTIFY, INFO):
            ev = {"class": cls, "rule": rule, "line": line[:MAX_LINE], "context": []}
            events.append(ev)
            last = ev if cls != INFO else None
        elif cls is None and last is not None and line[:1] in (" ", "\t"):
            if len(last["context"]) < MAX_CONTEXT and line.strip():
                last["context"].append(line.strip()[:MAX_LINE])
        else:
            last = None
    return events


# ---- log follower ----------------------------------------------------------

def _read_from(path, off):
    """Complete lines of path from byte offset off, and the offset after the
    last complete line (a partial last line waits for its newline)."""
    lines = []
    with open(path, "rb") as f:
        f.seek(off)
        while True:
            b = f.readline()
            if not b or not b.endswith(b"\n"):
                break
            off += len(b)
            lines.append(b.decode("utf-8", "replace"))
    return lines, off


def _file_with_inode(path, ino):
    """A file next to path that has inode ino (the log renamed by a
    rotation), or None. Only the log's own directory is searched: a rotation
    into another directory (logrotate olddir, a logs/ subdirectory) or one
    that compresses the renamed file at once loses the old file's tail."""
    d = os.path.dirname(os.path.abspath(path))
    try:
        with os.scandir(d) as it:
            for ent in it:
                try:
                    if ent.is_file(follow_symlinks=False) and ent.inode() == ino:
                        return ent.path
                except OSError:
                    continue
    except OSError:
        pass
    return None


def read_new_lines(path, pos, from_start=False):
    """Complete lines appended to path since pos ({"ino", "off"}). Returns
    (lines, new_pos). The first call starts at the end of the file unless
    from_start. After a rotation (new inode) the renamed old file, when it is
    still next to path, is read on from pos.off first; then path is read from
    offset 0. A shorter file with the same inode (truncated) restarts at 0."""
    st = os.stat(path)
    lines = []
    if pos is None:
        off = 0 if from_start else st.st_size
    elif pos.get("ino") != st.st_ino:
        old = _file_with_inode(path, pos.get("ino"))
        if old is not None:
            lines, _ = _read_from(old, pos.get("off", 0))
        off = 0
    elif st.st_size < pos.get("off", 0):
        off = 0
    else:
        off = pos.get("off", 0)
    more, off = _read_from(path, off)
    return lines + more, {"ino": st.st_ino, "off": off}


# ---- node probes -----------------------------------------------------------

def listening_ports(proc_net_texts):
    """TCP ports in LISTEN state (0A) from /proc/net/tcp{,6} text."""
    ports = set()
    for text in proc_net_texts:
        for row in text.splitlines()[1:]:
            f = row.split()
            if len(f) > 3 and f[3] == "0A" and ":" in f[1]:
                ports.add(int(f[1].rsplit(":", 1)[1], 16))
    return ports


def _read_proc_net():
    texts = []
    for p in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(p) as f:
                texts.append(f.read())
        except OSError:
            pass
    return texts or None


def unit_state(unit, scope, run=subprocess.run):
    """`systemctl is-active` word for the unit, or None when the probe
    itself failed."""
    cmd = ["systemctl"] + (["--user"] if scope == "user" else []) + ["is-active", unit]
    try:
        r = run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() or "unknown"


def gather_down(cfg, now, run=subprocess.run, proc_net=None):
    """{check: reason} for every check that ran; reason None = healthy.
    A check whose probe failed is left out (neither down nor up)."""
    down = {}
    log_file = cfg.get("log_file")
    try:
        mtime = os.stat(log_file).st_mtime
        down["log"] = None
        stale = cfg.get("log_stale_secs", 0)
        if stale > 0:
            age = int(now - mtime)
            down["log-stale"] = ("log not written for %ds" % age) if age > stale else None
    except OSError:
        down["log"] = "log file missing: %s" % log_file
    if cfg.get("unit"):
        st = unit_state(cfg["unit"], cfg.get("unit_scope", "system"), run)
        if st is not None:
            down["unit"] = None if st == "active" else "unit %s is %s" % (cfg["unit"], st)
    if cfg.get("listen_ports"):
        texts = _read_proc_net() if proc_net is None else proc_net
        if texts is not None:
            have = listening_ports(texts)
            for p in cfg["listen_ports"]:
                down["port:%d" % p] = None if p in have else "port %d not listening" % p
    return down


def node_transitions(prev_down, down_now):
    """PAGE node-down on a check going bad, NOTIFY node-up on its recovery.
    Updates prev_down in place."""
    events = []
    for key, reason in sorted(down_now.items()):
        if reason and key not in prev_down:
            prev_down[key] = reason
            events.append({"class": PAGE, "rule": "node-down", "line": reason, "context": []})
        elif reason is None and key in prev_down:
            was = prev_down.pop(key)
            events.append({"class": NOTIFY, "rule": "node-up",
                           "line": "recovered: " + was, "context": []})
    return events


# ---- messages and delivery -------------------------------------------------

def _stamp(now):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def render(label, cls, events, now):
    """(subject, body) for the PAGE or NOTIFY events of one pass."""
    rules = []
    for e in events:
        if e["rule"] not in rules:
            rules.append(e["rule"])
    head = "money loss" if cls == PAGE else "notice"
    subject = "[%s] %s %s: %s" % (label, cls, head, ", ".join(rules))
    body = ["%s %s, %s" % (label, head, _stamp(now))]
    for r in rules:
        evs = [e for e in events if e["rule"] == r]
        for e in evs[:MAX_PER_RULE]:
            body.append("- %s: %s" % (r, e["line"]))
            body.extend("    " + c for c in e["context"])
        if len(evs) > MAX_PER_RULE:
            body.append("  (+%d more %s)" % (len(evs) - MAX_PER_RULE, r))
    return subject, "\n".join(body) + "\n"


def render_info(label, counts, since, now):
    hours = max(now - since, 1) / 3600.0
    total = sum(counts.values())
    subject = "[%s] info: %d routine event(s) in %.1f h" % (label, total, hours)
    body = ["%s routine events %s .. %s (no page)" % (label, _stamp(since), _stamp(now))]
    for r in sorted(counts, key=lambda k: (-counts[k], k)):
        body.append("- %s: %d (%.1f/h)" % (r, counts[r], counts[r] / hours))
    return subject, "\n".join(body) + "\n"


def deliver(cmd, subject, body, run=subprocess.run):
    """True when cmd exited 0. No cmd: nothing to call, True."""
    if not cmd:
        return True
    argv = list(cmd) if isinstance(cmd, list) else shlex.split(cmd)
    try:
        r = run(argv + [subject], input=body, encoding="utf-8", errors="replace",
                capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


# ---- one pass --------------------------------------------------------------

def latch_steady(latch, events, now):
    """Page a steady fault (LATCHED rules) once; while it continues, page it
    again every LATCH_REPAGE seconds with the count of lines held back; after
    LATCH_QUIET seconds without a line, NOTIFY that it stopped. latch is the
    state dict; returns the events with the held-back lines removed."""
    keep = [e for e in events if not (e["class"] == PAGE and e["rule"] in LATCHED)]
    for rule in LATCHED:
        evs = [e for e in events if e["class"] == PAGE and e["rule"] == rule]
        cur = latch.get(rule)
        if evs:
            if cur is None:
                latch[rule] = {"since": now, "last_page": now, "last_seen": now, "held": 0}
                keep.extend(evs)
                continue
            cur["last_seen"] = now
            cur["held"] += len(evs)
            if now - cur["last_page"] >= LATCH_REPAGE:
                keep.append({"class": PAGE, "rule": rule, "context": [],
                             "line": "continues: %d line(s) since %s; latest: %s"
                                     % (cur["held"], _stamp(cur["last_page"]), evs[-1]["line"])})
                cur["last_page"], cur["held"] = now, 0
        elif cur is not None and now - cur["last_seen"] >= LATCH_QUIET:
            del latch[rule]
            keep.append({"class": NOTIFY, "rule": rule + "-stopped", "context": [],
                         "line": "no %s line since %s (first %s)"
                                 % (rule, _stamp(cur["last_seen"]), _stamp(cur["since"]))})
    return keep


def scan(cfg, state, now, from_start=False, dry_run=False,
         run=subprocess.run, proc_net=None, out=sys.stdout, err=sys.stderr):
    """One pass. Mutates state. Returns the exit status."""
    label = cfg.get("label", "c2pool-dash")
    events = []
    found = {p: t for p, t in state.get("found", {}).items() if now - t < FOUND_WINDOW}
    try:
        lines, state["log"] = read_new_lines(cfg["log_file"], state.get("log"), from_start)
        events.extend(classify_lines(lines, found, now))
    except OSError:
        pass                        # reported by the "log" check below
    state["found"] = found
    events = latch_steady(state.setdefault("latch", {}), events, now)
    events.extend(node_transitions(state.setdefault("down", {}),
                                   gather_down(cfg, now, run, proc_net)))

    info = state.setdefault("info", {"since": now, "counts": {}})
    for e in events:
        if e["class"] == INFO:
            info["counts"][e["rule"]] = info["counts"].get(e["rule"], 0) + 1
        else:
            out.write(json.dumps({"ts": _stamp(now), "class": e["class"], "rule": e["rule"],
                                  "line": e["line"]}) + "\n")

    status = 0
    pending = state.setdefault("pending_pages", [])
    pages = [e for e in events if e["class"] == PAGE]
    if pages:
        pending.append(render(label, PAGE, pages, now))
    kept = []
    for subject, body in pending:
        if dry_run:
            out.write(subject + "\n" + body)
        elif not deliver(cfg.get("page_cmd"), subject, body, run):
            kept.append([subject, body])
    if kept:
        status = 1
        err.write("dash_watch: %d page(s) not delivered, kept for retry\n" % len(kept))
    state["pending_pages"] = kept[-MAX_PENDING:]

    notes = [e for e in events if e["class"] == NOTIFY]
    if notes:
        subject, body = render(label, NOTIFY, notes, now)
        if dry_run:
            out.write(subject + "\n" + body)
        elif not deliver(cfg.get("notify_cmd"), subject, body, run):
            err.write("dash_watch: notify not delivered\n")

    if now - info["since"] >= cfg.get("info_report_secs", 3600):
        if info["counts"]:
            subject, body = render_info(label, info["counts"], info["since"], now)
            out.write(json.dumps({"ts": _stamp(now), "class": INFO, "rule": "summary",
                                  "counts": info["counts"]}) + "\n")
            if dry_run:
                out.write(subject + "\n" + body)
            elif not deliver(cfg.get("notify_cmd"), subject, body, run):
                err.write("dash_watch: info summary not delivered\n")
        state["info"] = {"since": now, "counts": {}}
    return status


# ---- configuration ---------------------------------------------------------

_KEYS = ("label", "log_file", "state_file", "page_cmd", "notify_cmd",
         "info_report_secs", "unit", "unit_scope", "listen_ports", "log_stale_secs")


class ConfigError(Exception):
    pass


def load_config(path, env):
    cfg = {}
    if path:
        try:
            with open(path) as f:
                cfg = json.load(f)
        except (OSError, ValueError) as e:
            raise ConfigError("cannot read config %s: %s" % (path, e))
        if not isinstance(cfg, dict):
            raise ConfigError("config %s is not a JSON object" % path)
        unknown = sorted(set(cfg) - set(_KEYS))
        if unknown:
            raise ConfigError("unknown config key(s): %s" % ", ".join(unknown))
    for k in _KEYS:
        v = env.get("C2POOL_WATCH_" + k.upper())
        if v is not None:
            cfg[k] = v
    try:
        for k in ("info_report_secs", "log_stale_secs"):
            if k in cfg:
                cfg[k] = int(cfg[k])
        if isinstance(cfg.get("listen_ports"), str):
            cfg["listen_ports"] = [int(p) for p in cfg["listen_ports"].split(",") if p.strip()]
        elif "listen_ports" in cfg:
            cfg["listen_ports"] = [int(p) for p in cfg["listen_ports"]]
    except (TypeError, ValueError) as e:
        raise ConfigError("bad numeric value: %s" % e)
    if cfg.get("unit_scope", "system") not in ("system", "user"):
        raise ConfigError("unit_scope must be system or user")
    cfg.setdefault("label", "c2pool-dash")
    cfg.setdefault("info_report_secs", 3600)
    cfg.setdefault("state_file", os.path.join(
        os.path.expanduser("~"), ".c2pool-dash-watch-%s.json" % cfg["label"]))
    return cfg


def _load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _lock(path):
    """An exclusive non-blocking lock on path: the open file, False when
    another process holds it, None where flock is unavailable."""
    try:
        import fcntl
    except ImportError:
        return None
    f = open(path, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return False
    return f


def _save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd")
    sp = sub.add_parser("scan", help="one incremental pass")
    sp.add_argument("--config", default=os.environ.get("C2POOL_WATCH_CONFIG"))
    sp.add_argument("--from-start", action="store_true",
                    help="first pass reads the whole log instead of starting at its end")
    sp.add_argument("--dry-run", action="store_true",
                    help="print messages, deliver nothing, keep the state unchanged")
    cp = sub.add_parser("classify", help="classify log lines, one JSON line each")
    cp.add_argument("files", nargs="*")
    args = ap.parse_args(argv)

    if args.cmd == "classify":
        counts = {}
        srcs = args.files or ["-"]
        for src in srcs:
            f = sys.stdin if src == "-" else open(src, encoding="utf-8", errors="replace")
            try:
                for e in classify_lines(f):
                    counts[e["class"]] = counts.get(e["class"], 0) + 1
                    print(json.dumps(e))
            finally:
                if f is not sys.stdin:
                    f.close()
        print(json.dumps({"summary": counts}))
        return 0
    if args.cmd != "scan":
        ap.print_help()
        return 2
    try:
        cfg = load_config(args.config, os.environ)
    except ConfigError as e:
        sys.stderr.write("dash_watch: %s\n" % e)
        return 2
    if not cfg.get("log_file"):
        sys.stderr.write("dash_watch: log_file is not configured\n")
        return 2
    lock = _lock(cfg["state_file"] + ".lock")
    if lock is False:
        sys.stderr.write("dash_watch: another scan holds %s.lock; skipped\n" % cfg["state_file"])
        return 0
    try:
        state = _load_state(cfg["state_file"])
        rc = scan(cfg, state, time.time(), from_start=args.from_start, dry_run=args.dry_run)
        if not args.dry_run:
            _save_state(cfg["state_file"], state)
        return rc
    finally:
        if lock is not None:
            lock.close()


if __name__ == "__main__":
    sys.exit(main())
