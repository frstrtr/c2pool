#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print the value a c2pool settings file (TOML) gives one key for one coin.

The file is read the way the node reads it (src/core/settings_file.cpp,
read_toml and file_path_to_canon): [a.b] section headers, key = value,
one-level inline tables, '#' comments outside double quotes, double-quoted
values unquoted, a leading "<coin>." dropped; the last value given wins.

Usage: c2pool_toml.py FILE COIN KEY
       e.g. c2pool_toml.py ~/.c2pool/c2pool.toml ltc web.explorer
Prints nothing when the file is absent, does not parse, or has no such key.
start.sh and start.bat use it to see "web.explorer = false".
"""
import sys


def strip_comment(line):
    in_str = False
    for i, c in enumerate(line):
        if c == '"':
            in_str = not in_str
        elif c == "#" and not in_str:
            return line[:i]
    return line


def unquote(v):
    t = v.strip()
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        return t[1:-1]
    return t


def inline_table(prefix, body):
    parts, cur, depth = [], "", 0
    for c in body:
        if c in "{[":
            depth += 1
        if c in "}]":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    if cur.strip():
        parts.append(cur)
    out = []
    for p in parts:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        out.append((prefix + "." + k.strip(), unquote(v)))
    return out


def read_toml(text):
    kv, section = [], ""
    for raw in text.split("\n"):
        line = strip_comment(raw).strip()
        if not line:
            continue
        if line[0] == "[":
            close = line.find("]")
            if close < 0:
                return None
            section = line[1:close].strip()
            continue
        if "=" not in line:
            return None
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        path = section + "." + key if section else key
        if val.startswith("{"):
            close = val.rfind("}")
            kv.extend(inline_table(path, val[1:close] if close >= 0 else val[1:]))
        else:
            kv.append((path, unquote(val)))
    return kv


def main(argv):
    if len(argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    path, coin, want = argv[1], argv[2], argv[3]
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            kv = read_toml(f.read())
    except OSError:
        return 0
    if kv is None:
        return 0
    value = None
    for fpath, lit in kv:
        canon = fpath[len(coin) + 1:] if fpath.startswith(coin + ".") else fpath
        if canon == want:
            value = lit
    if value is not None:
        print(value)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
