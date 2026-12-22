#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Source scan: a string a peer supplies is logged through core::log_text().

Over src/core, src/impl and src/pool, every LOG_* statement (from LOG_x << to
its ';') is split into its << operands. An operand is a violation when it
names a peer-supplied string and is not wrapped in core::log_text(...):

  - a version subversion: m_subversion, .subver / ->subver, peer_subver()
  - a reject message or reason, an alert signature: ->m_reason, ->m_message
    (on a reject), ->m_signature
  - a wire command name: rmsg->m_command (a parsed message's m_command is
    its type's own name)
  - the text of an exception caught around a message parse: e.what() /
    ec.what() in a LOG_* statement within PARSE_WINDOW lines after a
    `.parse(rmsg)` call (the catch blocks of that parse)

A statement that logs an internal value under one of these names carries the
marker comment `log-one-line: internal` on one of its lines. KNOWN lists the
sites another change owns, by file and operand text.

Run:  python3 tools/ci/check_log_one_line.py            (exit 1 on violations)
      python3 tools/ci/check_log_one_line.py --selftest  (the scanner's own KAT)
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCAN_DIRS = ("src/core", "src/impl", "src/pool")
PARSE_WINDOW = 30
MARKER = "log-one-line: internal"
# (file, operand text): left to another change.
KNOWN = {
    # the DASH lane trims the wire command at its copy in handle()
    ("src/impl/dash/coin/p2p_client.hpp", '(rmsg ? rmsg->m_command : std::string("<null>"))'),
}

_LOG = re.compile(r"\bLOG_[A-Z0-9_]+\s*<<")
_PEER_FIELD = re.compile(
    r"(\bm_subversion\b|(?:\.|->)subver\b|\bpeer_subver\(\)|->m_reason\b|->m_signature\b"
    r"|\brmsg->m_command\b)")
_REJECT_MESSAGE = re.compile(r"->m_message\b")
_WHAT = re.compile(r"\b(?:e|ec)\.what\(\)")
_PARSE = re.compile(r"\.parse\(\s*rmsg\s*\)")


def _strip_strings(text):
    """text with string and char literal contents blanked (same length)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            q = c
            out.append(c)
            i += 1
            while i < n and text[i] != q:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(q)
                i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _operands(stmt):
    """The << operands of a statement, split at top-level << only."""
    ops, depth, start, i = [], 0, None, 0
    while i < len(stmt):
        c = stmt[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and stmt.startswith("<<", i):
            if start is not None:
                ops.append(stmt[start:i])
            start = i + 2
            i += 2
            continue
        i += 1
    if start is not None:
        ops.append(stmt[start:])
    return [o.strip() for o in ops]


def _wrapped(op):
    return op.startswith("core::log_text(") or op.startswith("(") and "core::log_text(" in op


def _raw_operand(raw, m, op):
    """The operand as written (string literals intact), whitespace folded."""
    end = raw.find(";", m.end())
    stmt = raw[m.end() - 2:len(raw) if end < 0 else end]
    for cand in _operands(stmt):
        if " ".join(_strip_strings(cand).split()) == " ".join(op.split()):
            return " ".join(cand.split())
    return " ".join(op.split())


def scan_text(text, name="<text>"):
    """Violations in one source text: (name, line, operand)."""
    raw = text
    code = _strip_strings(text)
    parse_lines = [code.count("\n", 0, m.start()) + 1 for m in _PARSE.finditer(code)]
    found = []
    for m in _LOG.finditer(code):
        end = code.find(";", m.end())
        end = len(code) if end < 0 else end
        stmt = code[m.end() - 2:end]
        eol = raw.find("\n", end)
        raw_stmt = raw[m.start():len(raw) if eol < 0 else eol]
        if MARKER in raw_stmt:
            continue
        line = code.count("\n", 0, m.start()) + 1
        near_parse = any(0 <= line - p <= PARSE_WINDOW for p in parse_lines)
        is_reject = "rejected" in raw_stmt.lower()
        for op in _operands(stmt):
            if _wrapped(op):
                continue
            if (_PEER_FIELD.search(op)
                    or (is_reject and _REJECT_MESSAGE.search(op))
                    or (near_parse and _WHAT.search(op))):
                text = " ".join(op.split())
                if (name, _raw_operand(raw, m, op)) in KNOWN:
                    continue
                found.append((name, line, text[:80]))
    return found


def scan_tree(root=ROOT):
    found = []
    for d in SCAN_DIRS:
        for base, dirs, files in os.walk(os.path.join(root, d)):
            dirs[:] = [x for x in dirs if x != "test"]
            for f in files:
                if f.endswith((".cpp", ".hpp", ".h")):
                    p = os.path.join(base, f)
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        found.extend(scan_text(fh.read(), os.path.relpath(p, root)))
    return found


SELFTEST = [
    # (snippet, violations expected)
    ('LOG_INFO << "v" << " subver=" << msg->m_subversion;', 1),
    ('LOG_INFO << "v" << " subver=" << core::log_text(msg->m_subversion);', 0),
    ('LOG_WARNING << "Peer rejected " << msg->m_message << ": " << msg->m_reason;', 2),
    ('LOG_WARNING << "Peer rejected " << core::log_text(msg->m_message) << ": "\n'
     '            << core::log_text(msg->m_reason);', 0),
    ('LOG_WARNING << "alert: " << msg->m_signature;', 1),
    ('LOG_INFO << m_tag << " (subver=" << s.subver << ")";', 1),
    ('LOG_INFO << m_tag << " subver=" << session->peer_subver();', 1),
    ('LOG_DEBUG_P2P << "drop " << (rmsg ? rmsg->m_command : std::string("x"));', 1),
    ('LOG_DEBUG_P2P << "drop " << (rmsg ? core::log_text(rmsg->m_command) : std::string("x"));', 0),
    ('try { r = h.parse(rmsg); } catch (const std::out_of_range& ec) {\n'
     '    LOG_ERROR << "NodeP2P: " << ec.what();\n}', 1),
    ('try { r = h.parse(rmsg); } catch (const std::out_of_range& ec) {\n'
     '    LOG_ERROR << "NodeP2P: " << core::log_text(ec.what(), 512);\n}', 0),
    ('LOG_ERROR << "Failed to start: " << e.what();', 0),          # no parse nearby
    ('LOG_INFO << "m_subversion is logged; subver=" << n;', 0),     # names in a literal
    ('LOG_INFO << "x" << s.subver; // log-one-line: internal', 0),
    ('LOG_INFO << "sent " << m_message << " ok";', 0),              # not a reject, not ->
    ('LOG_INFO << "[" << m_chain_label << "] version: " << msg->m_command;', 0),   # type name
]


def selftest():
    bad = 0
    for snippet, want in SELFTEST:
        got = len(scan_text(snippet))
        if got != want:
            bad += 1
            print("selftest FAIL: want %d got %d: %s" % (want, got, snippet.replace("\n", " ")))
    print("check_log_one_line selftest: %d case(s), %d failed" % (len(SELFTEST), bad))
    return 1 if bad else 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    rc = selftest()
    found = scan_tree()
    for name, line, op in found:
        print("%s:%d: peer-supplied string logged without core::log_text(): %s" % (name, line, op))
    print("check_log_one_line: %d violation(s) in %s" % (len(found), ", ".join(SCAN_DIRS)))
    return 1 if (found or rc) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
