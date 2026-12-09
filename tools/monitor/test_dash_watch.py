#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/monitor/dash_watch.py (#957).

Fixture log lines, at least one per rule, each with its expected class.
A REJECT low-diff share line is INFO and never pages; a bad-cb block reject
pages. Also covers the scan pass (page / notify / hourly INFO rate), node-down
probes, page retry, log rotation and the configuration loader.

Run from the repo root:  python3 tools/monitor/test_dash_watch.py
"""

import io
import json
import os
import re
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import dash_watch as dw  # noqa: E402

T = "[00:06:12.104511]"

# The three lines that paged at 2026-07-29 15:51 (#957), verbatim.
ISSUE_957_LINES = [
    "[15:51:59] [Stratum] REJECT low-diff user=XoZc... job=job_247 hash_diff=1.21868e-09 required=4",
    "[15:52:20] [Stratum] REJECT low-diff user=XoZc... job=job_574 hash_diff=2.82513e-10 required=0",
    "[15:52:20] [Stratum] REJECT low-diff user=XoZc... job=job_600 hash_diff=3.68537e-10 required=0",
]

# (line, class, rule). Addresses are RFC 5737 documentation addresses.
FIXTURES = [
    # ---- INFO: per-share stratum rejects
    (ISSUE_957_LINES[0], dw.INFO, "share-reject"),
    (T + "[info] [Stratum] REJECT low-diff user=XtestMiner000 job=job_9 hash_diff=0.5 "
         "required=4 issued=4 vardiff=4", dw.INFO, "share-reject"),
    (T + "[info] [Stratum] Stale share from XtestMiner000 for expired job job_8 (active_jobs=4)",
     dw.INFO, "share-reject"),
    (T + "[info] [Stratum] duplicate submit from XtestMiner000 (job=job_9)", dw.INFO, "share-reject"),
    (T + "[info] [Stratum] REJECT bad-params user=XtestMiner000 nparams=3", dw.INFO, "share-reject"),
    (T + "[warning] [Stratum] REJECTED mining.authorize: payout address not valid",
     dw.INFO, "share-reject"),
    # ---- IGNORE: other [Stratum] lines, even with money-loss words in them
    (T + "[info] [Stratum] authorized user=orphan-lost-bad-cb-reached-NEITHER-sink",
     dw.IGNORE, "stratum-other"),
    # ---- INFO: peer churn
    (T + "[warning] [Pool] Peer 192.0.2.10:8999 disconnected: End of file", dw.INFO, "peer-churn"),
    (T + "[info] [Pool] Dialing outbound peer 192.0.2.11:8999", dw.INFO, "peer-churn"),
    (T + "[info] [COIN-P2P] connected to 192.0.2.20:9999 — sending version (proto 70230); pool 3/8",
     dw.INFO, "peer-churn"),
    (T + "[warning] [COIN-P2P] peer 192.0.2.20:9999 disconnected after 3600s: read error "
         "— pool 2/8 (refill armed)", dw.INFO, "peer-churn"),
    # ---- INFO: status lines that carry the words orphan / bad-cb
    (T + "[warning] [MNS-SM] payout-split DESYNC h=2600002 mn=0123456789abcdef: coinbase does "
         "not pay the (owner,operator) set this state predicts (bps=1000) — a template built "
         "from it is the h=2516595 bad-cb-payee class. Demoted to SPLIT_UNKNOWN (serve gate "
         "refuses this payee until re-proven).", dw.INFO, "mn-payee-desync"),
    (T + "[info] [BLOCK-LEDGER] chain=DASH found_total=12 attributed=11 relay_or_unenriched=1 "
         "accepted=11 orphan=1 stale=0 pending=0 last_found=h=2600000 last_found_age=60s "
         "last_accepted=h=2599990 source=found_blocks_db rotation_safe=1", dw.INFO, "ledger-summary"),
    (T + "[info] [EMBED-STATUS] arm=would-serve cause=none value=0 threshold=0 populated=1",
     dw.INFO, "ledger-summary"),
    (T + "[info] [EMBED-CUMULATIVE] epochs=3 commit=unknown observed=600s off_embedded=0s",
     dw.INFO, "ledger-summary"),
    (T + "[error] [STALE-SERVE] check=io-silence served=2600000 obs=2600000 src=p2p io_silent=31s "
         "threshold=30s sessions=0 — the io thread has not ticked; served work may be dead",
     dw.INFO, "stale-serve-idle"),
    (T + "[warning] [EMB-DASH] won-block: no dashd submitblock backup arm wired "
         "(daemonless deployment).", dw.INFO, "relay-arm-degraded"),
    (T + "[error] [COIN-P2P] no handshaked coin-network peer; cannot relay won block over "
         "embedded P2P", dw.INFO, "relay-arm-degraded"),
    (T + "[error] HTTP session error: unexpected end of stream", dw.INFO, "log-error"),
    # ---- PAGE: money loss
    (T + "[error] [EMB-DASH] won-block reached NEITHER sink -- block NOT relayed!",
     dw.PAGE, "block-not-broadcast"),
    ("[DASH-STRATUM-BLOCK] reached NEITHER sink (no embedded P2P peer AND no dashd RPC creds) "
     "-- won block NOT broadcast", dw.PAGE, "block-not-broadcast"),
    (T + "[error] [EMB-DASH] height-race won-block reached NEITHER sink -- block NOT relayed!",
     dw.PAGE, "block-not-broadcast"),
    (T + "[error] submit_block_hex result: \"bad-cb-payee\"", dw.PAGE, "block-rejected"),
    (T + "[error] [DASH-STRATUM-PAYEE-GUARD] WON BLOCK LOCALLY REJECTED, NOT submitted: payee "
         "missing user=XtestMiner000 job=job_17 -- a coinbase that omits a mandated payee script "
         "is a guaranteed bad-cb-payee network reject", dw.PAGE, "block-rejected"),
    (T + "[warning] [COIN-P2P] peer rejected block (code=16): bad-cb-payee hash=00000000000000ab",
     dw.PAGE, "block-rejected"),
    (T + "[warning] [EMB-DASH] height-race won-block: local dashd REJECTED it -- NOT relaying",
     dw.PAGE, "block-rejected"),
    (T + "[error] [ISLOCK-CONFLICT] won block height=2600001 carries tx 0123456789abcdef spending "
         "fedcba9876543210:0, locked by a VERIFIED islock", dw.PAGE, "block-rejected"),
    ("  ---  BLOCK ORPHANED — Dash height 2600000  ---", dw.PAGE, "block-orphaned"),
    (T + "[warning] [Pool] DEEP REORG — Dash height 2600000 was CONFIRMED but now ORPHANED "
         "(had 2 confs)", dw.PAGE, "block-orphaned"),
    (T + "[warning] [compute_dash_payouts] sum mismatch: worker_payout=100 check=99 diff=1",
     dw.PAGE, "payout-mismatch"),
    (T + "[error] [STALE-SERVE] check=height-skew served=2600000 obs=2600003 src=p2p behind=3 "
         "threshold=2 age=90s sustain=60s sessions=26 — miners are working a height the "
         "network has passed", dw.PAGE, "stale-serve"),
    # ---- NOTIFY
    (T + "[warning] [DASH-STRATUM-BLOCK] *** BLOCK FOUND *** user=XtestMiner000 height~=2600000 "
         "pow_hash=00000000000abcde job=job_17", dw.NOTIFY, "block-found"),
    (T + "[warning] [DASH-STRATUM-BLOCK] *** BLOCK FOUND *** user=bad-cb-orphan height~=2600000",
     dw.NOTIFY, "block-found"),
    ("  +++  BLOCK CONFIRMED — FOUND BY THIS NODE  +++", dw.NOTIFY, "block-confirmed"),
    ("  +++  POOL BLOCK CONFIRMED — found by ANOTHER sharechain node  +++",
     dw.NOTIFY, "block-confirmed"),
    # ---- no page: lines that name a reject reason but report no reject of our block
    (T + "[error] [DASH-V24] CROSS-CHECK FAILED h=2600000 0123456789abcdef: CbTx version 3 is "
         "one Dash Core rejects at this height (bad-cbtx-version) -- v24 state LATCHED UNKNOWN "
         "until this block leaves our best chain; the embedded arm fails closed", dw.INFO,
     "log-error"),
    (T + "[warning] [EMBED-GATE] h=2600001 REFUSE embedded template: MN payment due but payee "
         "unresolvable from a non-empty MN set -- falling back to dashd GBT [#996 bad-cb-payee "
         "fail-closed].", None, None),
    # ---- no class
    (T + "[info] Pseudoshare accepted user=XtestMiner000 diff=4", None, None),
    (T + "[warning] [EMB-DASH] DEEP REORG: old_tip=2600000 new_tip=2600001 depth=3", None, None),
]

# The single alternation of the watcher that paged (#957).
OLD_ALTERNATION = re.compile(r"orphan|lost|bad-cb|reject", re.I)


class FakeRun:
    """Stands in for subprocess.run: records deliveries, answers systemctl."""

    def __init__(self, rc=0, unit="active"):
        self.rc, self.unit, self.calls = rc, unit, []

    def __call__(self, argv, **kw):
        if argv[0] == "systemctl":
            return _Res(0, self.unit + "\n")
        self.calls.append((argv, kw.get("input", "")))
        return _Res(self.rc, "")


class _Res:
    def __init__(self, rc, out):
        self.returncode, self.stdout = rc, out


class ClassifyTest(unittest.TestCase):
    def test_fixture_classes(self):
        for line, cls, rule in FIXTURES:
            with self.subTest(line=line[:70]):
                self.assertEqual(dw.classify(line), (cls, rule))

    def test_every_rule_has_a_fixture(self):
        names = {r[0] for r in dw.RULES} | {"log-error"}
        self.assertEqual(names - {f[2] for f in FIXTURES}, set())

    def test_issue_957_lines_never_page(self):
        for line in ISSUE_957_LINES:
            self.assertTrue(OLD_ALTERNATION.search(line), "old alternation pages on it")
            self.assertEqual(dw.classify(line), (dw.INFO, "share-reject"))

    def test_bad_cb_pages(self):
        self.assertEqual(dw.classify(T + "[error] submit_block_hex result: \"bad-cb-payee\"")[0],
                         dw.PAGE)

    def test_stratum_lines_cannot_page(self):
        words = ["bad-cb-payee", "orphan", "lost", "reached NEITHER sink", "BLOCK ORPHANED",
                 "submit_block_hex result: x", "[STALE-SERVE] check=io sessions=9"]
        for w in words:
            for line in ("[Stratum] REJECT low-diff user=%s job=j hash_diff=1 required=4" % w,
                         T + "[error] [Stratum] REJECT low-diff user=%s job=j" % w,
                         T + "[info] [Stratum] something user=%s" % w):
                with self.subTest(line=line):
                    self.assertNotEqual(dw.classify(line)[0], dw.PAGE)

    def test_old_alternation_paged_on_routine_lines(self):
        hit = {f[2] for f in FIXTURES
               if f[1] in (dw.INFO, dw.IGNORE) and OLD_ALTERNATION.search(f[0])}
        self.assertTrue({"share-reject", "stratum-other", "mn-payee-desync",
                         "ledger-summary"} <= hit, hit)

    def test_multiline_context(self):
        lines = [T + "[warning] ", "  ---  BLOCK ORPHANED — Dash height 2600000  ---",
                 "  Chain:      Dash", "  Height:     2600000",
                 "  Block hash: 00000000000000000000000000000000000000000000000000000000000000ab",
                 T + "[info] next record", "  not context"]
        ev = dw.classify_lines(lines)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["rule"], "block-orphaned")
        self.assertEqual(ev[0]["context"][1], "Height:     2600000")
        self.assertEqual(len(ev[0]["context"]), 3)


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "node.log")
        with open(self.log, "w") as f:
            f.write(T + "[info] history before the watcher started\n")
            f.write(T + "[error] [EMB-DASH] won-block reached NEITHER sink -- old history\n")
        self.cfg = dw.load_config(None, {"C2POOL_WATCH_LOG_FILE": self.log,
                                         "C2POOL_WATCH_PAGE_CMD": "pager --to ops",
                                         "C2POOL_WATCH_NOTIFY_CMD": "notifier",
                                         "C2POOL_WATCH_STATE_FILE": os.path.join(self.tmp.name, "s")})
        self.now = 1_800_000_000

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, lines):
        with open(self.log, "a") as f:
            f.write("".join(l + "\n" for l in lines))

    def run_scan(self, state, run, **kw):
        out = io.StringIO()
        rc = dw.scan(self.cfg, state, self.now, run=run, proc_net=[], out=out,
                     err=io.StringIO(), **kw)
        return rc, out.getvalue()

    def calls_to(self, run, prog):
        return [c for c in run.calls if c[0][0] == prog]

    def test_page_only_on_money_loss(self):
        state, run = {}, FakeRun()
        rc, _ = self.run_scan(state, run)
        self.assertEqual((rc, run.calls), (0, []), "first pass starts at the end of the log")

        self.append([f[0] for f in FIXTURES])
        rc, out = self.run_scan(state, run)
        self.assertEqual(rc, 0)
        pages = self.calls_to(run, "pager")
        self.assertEqual(len(pages), 1)
        argv, body = pages[0]
        self.assertEqual(argv[:3], ["pager", "--to", "ops"])
        self.assertTrue(argv[3].startswith("[c2pool-dash] PAGE money loss: "))
        for line, cls, rule in FIXTURES:
            if cls == dw.PAGE:
                self.assertIn(line[:dw.MAX_LINE], body)
                self.assertIn(rule, argv[3])
            elif line.strip():
                self.assertNotIn(line.strip(), body)
        self.assertNotIn("old history", body)
        notes = self.calls_to(run, "notifier")
        self.assertEqual(len(notes), 1)
        self.assertIn("block-found", notes[0][0][-1])
        self.assertIn("BLOCK CONFIRMED", notes[0][1])
        n_info = sum(1 for f in FIXTURES if f[1] == dw.INFO)
        self.assertEqual(sum(state["info"]["counts"].values()), n_info)
        self.assertEqual(len([l for l in out.splitlines() if '"class": "PAGE"' in l]),
                         sum(1 for f in FIXTURES if f[1] == dw.PAGE))

        run.calls.clear()
        self.append(ISSUE_957_LINES * 40)
        self.now += 300
        rc, _ = self.run_scan(state, run)
        self.assertEqual((rc, run.calls), (0, []), "low-diff rejects page nothing")
        self.assertEqual(state["info"]["counts"]["share-reject"], 6 + 120)

        self.now += 3600
        rc, out = self.run_scan(state, run)
        self.assertEqual(self.calls_to(run, "pager"), [])
        notes = self.calls_to(run, "notifier")
        self.assertEqual(len(notes), 1)
        self.assertIn("info:", notes[0][0][-1])
        self.assertIn("- share-reject: 126 (", notes[0][1])
        self.assertIn("/h)", notes[0][1])
        self.assertEqual(state["info"]["counts"], {})

    def test_undelivered_page_is_retried(self):
        state = {}
        self.run_scan(state, FakeRun())
        self.append([T + "[error] submit_block_hex result: \"bad-cb-payee\""])
        rc, _ = self.run_scan(state, FakeRun(rc=1))
        self.assertEqual(rc, 1)
        self.assertEqual(len(state["pending_pages"]), 1)
        state = json.loads(json.dumps(state))          # survives the state file
        run = FakeRun()
        rc, _ = self.run_scan(state, run)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.calls_to(run, "pager")), 1)
        self.assertIn("bad-cb-payee", self.calls_to(run, "pager")[0][1])
        self.assertEqual(state["pending_pages"], [])

    def test_node_down_pages_once_and_recovers(self):
        self.cfg.update(unit="c2pool-dash", listen_ports=[7903, 8999])
        listen_8999 = ["  sl  local_address rem_address   st\n"
                       "   0: 00000000:2327 00000000:0000 0A 00000000:00000000\n"
                       "   1: 00000000:1EDF 0100007F:D431 01 00000000:00000000\n"]
        state = {}
        run = FakeRun(unit="failed")
        dw.scan(self.cfg, state, self.now, run=run, proc_net=listen_8999, out=io.StringIO())
        pages = self.calls_to(run, "pager")
        self.assertEqual(len(pages), 1)
        self.assertIn("node-down", pages[0][0][-1])
        self.assertIn("unit c2pool-dash is failed", pages[0][1])
        self.assertIn("port 7903 not listening", pages[0][1])
        self.assertNotIn("port 8999", pages[0][1])

        run = FakeRun(unit="failed")
        dw.scan(self.cfg, state, self.now + 300, run=run, proc_net=listen_8999, out=io.StringIO())
        self.assertEqual(run.calls, [], "a steady fault pages once")

        both = [listen_8999[0] + "   2: 00000000:1EDF 00000000:0000 0A 00000000:00000000\n"]
        run = FakeRun(unit="active")
        dw.scan(self.cfg, state, self.now + 600, run=run, proc_net=both, out=io.StringIO())
        self.assertEqual(self.calls_to(run, "pager"), [])
        notes = self.calls_to(run, "notifier")
        self.assertEqual(len(notes), 1)
        self.assertIn("node-up", notes[0][0][-1])
        self.assertEqual(state["down"], {})

    def test_log_stale_and_missing(self):
        self.cfg["log_stale_secs"] = 600
        os.utime(self.log, (self.now - 900, self.now - 900))
        down = dw.gather_down(self.cfg, self.now, FakeRun(), proc_net=[])
        self.assertTrue(down["log-stale"].startswith("log not written for 900s"))
        os.utime(self.log, (self.now - 10, self.now - 10))
        self.assertIsNone(dw.gather_down(self.cfg, self.now, FakeRun(), proc_net=[])["log-stale"])
        self.cfg["log_file"] = os.path.join(self.tmp.name, "absent.log")
        self.assertIn("log file missing", dw.gather_down(self.cfg, self.now, FakeRun(), [])["log"])

    def test_rotation_and_partial_line(self):
        pos = None
        lines, pos = dw.read_new_lines(self.log, pos, from_start=True)
        self.assertEqual(len(lines), 2)
        with open(self.log, "a") as f:
            f.write("complete\npartial")
        lines, pos = dw.read_new_lines(self.log, pos)
        self.assertEqual(lines, ["complete\n"])
        with open(self.log, "a") as f:
            f.write(" end\n")
        lines, pos = dw.read_new_lines(self.log, pos)
        self.assertEqual(lines, ["partial end\n"])
        with open(self.log, "w") as f:
            f.write("after truncate\n")
        lines, pos = dw.read_new_lines(self.log, pos)
        self.assertEqual(lines, ["after truncate\n"])
        os.replace(self.log, self.log + ".1")
        with open(self.log, "w") as f:
            f.write("rotated one\nrotated two\n" + "x" * 100 + "\n")
        lines, pos = dw.read_new_lines(self.log, pos)
        self.assertEqual(lines[:2], ["rotated one\n", "rotated two\n"])

    def test_deliver_contract(self):
        sink = os.path.join(self.tmp.name, "sink.py")
        got = os.path.join(self.tmp.name, "got.json")
        with open(sink, "w") as f:
            f.write("import json, sys\n"
                    "json.dump({'argv': sys.argv[1:], 'body': sys.stdin.read()},"
                    " open(sys.argv[1], 'w'))\n")
        self.assertTrue(dw.deliver([sys.executable, "-I", sink, got], "subj", "body\n"))
        with open(got) as f:
            self.assertEqual(json.load(f), {"argv": [got, "subj"], "body": "body\n"})
        self.assertFalse(dw.deliver([sys.executable, "-I", "-c", "raise SystemExit(3)"], "s", "b"))
        self.assertFalse(dw.deliver([os.path.join(self.tmp.name, "no-such-cmd")], "s", "b"))


class ConfigTest(unittest.TestCase):
    def test_file_env_and_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json")
            with open(p, "w") as f:
                json.dump({"log_file": "/x.log", "listen_ports": [7903], "label": "n1"}, f)
            cfg = dw.load_config(p, {"C2POOL_WATCH_LISTEN_PORTS": "7903, 8999",
                                     "C2POOL_WATCH_INFO_REPORT_SECS": "600"})
            self.assertEqual(cfg["listen_ports"], [7903, 8999])
            self.assertEqual(cfg["info_report_secs"], 600)
            self.assertTrue(cfg["state_file"].endswith(".c2pool-dash-watch-n1.json"))
            with open(p, "w") as f:
                json.dump({"log_fle": "/x.log"}, f)
            with self.assertRaises(dw.ConfigError):
                dw.load_config(p, {})
            with self.assertRaises(dw.ConfigError):
                dw.load_config(None, {"C2POOL_WATCH_UNIT_SCOPE": "session"})


if __name__ == "__main__":
    prog = unittest.main(exit=False, verbosity=1)
    r = prog.result
    print("dash_watch self-test: ran=%d failures=%d errors=%d"
          % (r.testsRun, len(r.failures), len(r.errors)))
    sys.exit(0 if r.wasSuccessful() else 1)
