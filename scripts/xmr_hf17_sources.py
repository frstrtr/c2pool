#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
#
# This file is part of c2pool and is distributed under the terms of the GNU
# Affero General Public License, version 3 or (at your option) any later
# version. See COPYING in the repository root.
"""Compare c2pool's hard fork 17 (FCMP++ / Carrot) values with Monero's source.

usage: xmr_hf17_sources.py --c2pool DIR [--c2pool-ref REF]
                           --monero DIR [--monero-ref REF] [--also-ref REF ...]

DIR is a local git checkout. With a REF the files are read from that commit
(git show REF:path) and the working tree is not looked at; without one the
working tree is read, which is how a changed value is tested.

--also-ref names further refs of the Monero checkout (for example
origin/master, origin/release-v0.18); for every upstream row the script says
whether the same upstream text is present there. That is how "merged" and
"released" are read, without a third checkout.

Every row prints both values with file:line. Statuses:
  EQUAL          both sides found and equal
  DIFF           both sides found and different
  UPSTREAM-ONLY  upstream has the value or rule, our files do not
  OURS-ONLY      our files have it, the upstream source named here does not
  NO-SOURCE      our value has no upstream constant (a lane value); shown only
Exit status: 0 when no row is DIFF, 1 otherwise, 2 on a usage or read error.

Python 3 standard library only. It reads files; it changes nothing.
"""

import argparse
import ast
import re
import subprocess
import sys

U64 = (1 << 64) - 1

# ---------------------------------------------------------------------------
# File access
# ---------------------------------------------------------------------------


class Side:
    def __init__(self, name, root, ref):
        self.name, self.root, self.ref = name, root, ref
        self._cache = {}

    def text(self, path, ref=None):
        ref = self.ref if ref is None else ref
        key = (path, ref)
        if key not in self._cache:
            if ref:
                p = subprocess.run(["git", "-C", self.root, "show", f"{ref}:{path}"],
                                   capture_output=True, text=True)
                self._cache[key] = p.stdout if p.returncode == 0 else None
            else:
                try:
                    with open(f"{self.root}/{path}", encoding="utf-8") as f:
                        self._cache[key] = f.read()
                except OSError:
                    self._cache[key] = None
        return self._cache[key]

    def find(self, path, pattern, group=1, ref=None, flags=re.M):
        """(captured text, 'path:line') or None."""
        t = self.text(path, ref)
        if t is None:
            return None
        m = re.search(pattern, t, flags)
        if not m:
            return None
        line = t.count("\n", 0, m.start(group)) + 1
        return m.group(group), f"{path}:{line}"

    def label(self):
        return f"{self.root}@{self.ref}" if self.ref else f"{self.root} (working tree)"


# ---------------------------------------------------------------------------
# A small C integer-expression reader: digits, + - * / ~ << and parentheses,
# with casts and integer suffixes removed. Anything else is refused.
# ---------------------------------------------------------------------------

_CASTS = re.compile(r"\(\s*(?:std::)?u?int(?:8|16|32|64)_t\s*\)|\(\s*size_t\s*\)")


def c_int(expr, names=None):
    e = expr.strip()
    e = re.sub(r"~\s*std::uint64_t\s*\{\s*0\s*\}", str(U64), e)
    e = _CASTS.sub("", e)
    e = re.sub(r"(?<=[0-9a-fA-FxX])(?:ull|ULL|ul|UL|u|U|ll|LL)\b", "", e)
    e = re.sub(r"/\*.*?\*/", "", e)
    for k, v in (names or {}).items():
        e = re.sub(rf"\b{re.escape(k)}\b", str(v), e)
    tree = ast.parse(e, mode="eval")

    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.Invert)):
            return (-ev(n.operand) if isinstance(n.op, ast.USub) else ~ev(n.operand)) & U64
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            ops = {ast.Add: a + b, ast.Sub: a - b, ast.Mult: a * b,
                   ast.Div: a // b if b else None, ast.FloorDiv: a // b if b else None,
                   ast.LShift: a << b}
            for t, v in ops.items():
                if isinstance(n.op, t):
                    return v
        raise ValueError(f"not a plain integer expression: {expr!r}")

    return ev(tree)


# ---------------------------------------------------------------------------
# Our side: the four files of the task, plus the two headers whose constants
# they name (pathb_params.hpp, pathb_emission.hpp, xmr_tx_weight.hpp).
# ---------------------------------------------------------------------------

HF_TABLE = "src/impl/xmr/native/consensus/xmr_hf_table.hpp"
HF_POLICY = "src/impl/xmr/native/consensus/xmr_hf_policy.hpp"
BLOCK_PARSE = "src/impl/xmr/native/consensus/xmr_block_parse.hpp"
DIGEST_KAT = "src/impl/xmr/pathb/test/v37_xmr_monero_rules_digest_kat.cpp"
PATHB_PARAMS = "src/impl/xmr/pathb/pathb_params.hpp"
PATHB_EMISSION = "src/impl/xmr/pathb/pathb_emission.hpp"
TX_WEIGHT = "src/impl/xmr/native/consensus/xmr_tx_weight.hpp"
OUR_FILES = [HF_TABLE, HF_POLICY, BLOCK_PARSE, DIGEST_KAT, PATHB_PARAMS, PATHB_EMISSION]

# Upstream files (monero tree layout, the same on every branch read here).
CFG = "src/cryptonote_config.h"
HARDFORKS = "src/hardforks/hardforks.cpp"
HARDFORK_CPP = "src/cryptonote_basic/hardfork.cpp"
BASIC_H = "src/cryptonote_basic/cryptonote_basic.h"
BASIC_IMPL = "src/cryptonote_basic/cryptonote_basic_impl.cpp"
FMT_UTILS = "src/cryptonote_basic/cryptonote_format_utils.cpp"
BLOCKCHAIN = "src/cryptonote_core/blockchain.cpp"
RCT_TYPES = "src/ringct/rctTypes.h"
RX_SLOW = "src/crypto/rx-slow-hash.c"
CARROT_TYPES = "src/carrot_core/core_types.h"
CRYPTO_H = "src/crypto/crypto.h"


def define(name):
    """A #define's value text in cryptonote_config.h."""
    return (CFG, rf"^#define\s+{name}\s+(.+?)\s*(?://.*)?$")


def kat_entries(ours):
    """id -> (class, hf16 value, hf17 value, path:line) from the KAT's want[] table."""
    t = ours.text(DIGEST_KAT)
    out = {}
    if t is None:
        return out
    for m in re.finditer(r"\{(\d+),\s*MoneroRuleClass::(\w+),\s*([^,{}]+(?:\{[^}]*\})?[^,{}]*),\s*([^{}]+?)\}", t):
        line = t.count("\n", 0, m.start()) + 1
        out[int(m.group(1))] = (m.group(2), c_int(m.group(3)), c_int(m.group(4)), f"{DIGEST_KAT}:{line}")
    return out


class Row:
    def __init__(self, rid, what, ours=None, theirs=None, kind="value", anchor=None, note=""):
        self.rid, self.what, self.kind, self.note = rid, what, kind, note
        self.ours, self.theirs = ours, theirs  # each: (value, where) or None
        self.anchor = anchor  # (path, regex) re-checked at --also-ref


def line_anchor(side, where):
    """A regex for the exact source line at 'path:line' (whitespace-tolerant),
    so --also-ref reports whether the same line, value included, is there."""
    path, line = where.rsplit(":", 1)
    t = side.text(path) or ""
    src = t.split("\n")[int(line) - 1].strip()
    return path, r"^\s*" + r"\s+".join(re.escape(w) for w in src.split()) + r"\s*$"


def up_val(up, path, pattern, conv=c_int, group=1):
    r = up.find(path, pattern, group)
    if r is None:
        return None, (path, pattern)
    try:
        return (conv(r[0]), r[1]), line_anchor(up, r[1])
    except (ValueError, SyntaxError):
        return (r[0].strip(), r[1]), line_anchor(up, r[1])


def our_val(ours, path, pattern, conv=c_int, group=1):
    r = ours.find(path, pattern, group)
    if r is None:
        return None
    try:
        return conv(r[0]), r[1]
    except (ValueError, SyntaxError):
        return r[0].strip(), r[1]


def up_define(up, name):
    return up_val(up, *define(name))


def build_rows(ours, up):
    rows = []
    K = kat_entries(ours)

    def kat(i, col):
        if i not in K:
            return None
        cls, a, b, where = K[i]
        return (a if col == 16 else b), where

    def add(*a, **k):
        rows.append(Row(*a, **k))

    # --- the fork number and the fence -------------------------------------
    v, a = up_define(up, "HF_VERSION_FCMP_PLUS_PLUS")
    add("F1", "HF_VERSION_FCMP_PLUS_PLUS", our_val(ours, PATHB_PARAMS, r"HF_VERSION_FCMP_PLUS_PLUS\s*=\s*(\d+)"), v, anchor=a)
    v, a = up_define(up, "HF_VERSION_CARROT")
    add("F2", "HF_VERSION_CARROT", our_val(ours, PATHB_PARAMS, r"HF_VERSION_CARROT\s*=\s*(\d+)"), v, anchor=a)
    v, a = up_define(up, "MAX_HF_VERSION")
    add("F3", "highest version: ours MAX_IMPLEMENTED_HF_VERSION (the fence) / upstream MAX_HF_VERSION",
        our_val(ours, HF_TABLE, r"MAX_IMPLEMENTED_HF_VERSION\s*=\s*(\d+)"), v, kind="info", anchor=a,
        note="different meaning on each side; shown, not judged")

    # --- heights -------------------------------------------------------------
    for net, arr_ours, arr_up in (("mainnet", "MAINNET_HARD_FORKS", "mainnet_hard_forks"),
                                  ("testnet", "TESTNET_HARD_FORKS", "testnet_hard_forks"),
                                  ("stagenet", "STAGENET_HARD_FORKS", "stagenet_hard_forks")):
        o = ours.find(HF_TABLE, rf"{arr_ours}\[\]\s*=\s*\{{(.*?)\}};", flags=re.S)
        u = up.find(HARDFORKS, rf"{arr_up}\[\]\s*=\s*\{{(.*?)\}};", flags=re.S)
        orow = {int(x): int(y) for x, y in re.findall(r"\{\s*(\d+),\s*(\d+)\s*\}", o[0])} if o else {}
        urow = {}
        if u:
            body = u[0]
            for m in re.finditer(r"\{\s*(\d+),\s*(\d+),\s*\d+,\s*\d+[^}]*\}", body):
                ver = int(m.group(1))
                before = body[:m.start()].rstrip().rsplit("\n", 2)[-1].strip()
                line = int(u[1].rsplit(":", 1)[1]) + body.count("\n", 0, m.start())
                urow[ver] = (int(m.group(2)), f"{HARDFORKS}:{line}", before if before.startswith("//") else "")
        for ver in sorted(set(urow) | set(orow)):
            if ver < 17:
                continue  # heights up to v16 are not this table's subject
            ov = (orow[ver], f"{HF_TABLE}:{o[1].split(':')[1]}") if ver in orow else None
            uv = (urow[ver][0], urow[ver][1]) if ver in urow else None
            add(f"H{ver}-{net}", f"{net} activation height of v{ver}", ov, uv,
                note=("upstream comment: " + urow[ver][2]) if ver in urow and urow[ver][2] else "",
                anchor=(HARDFORKS, rf"\{{\s*{ver},\s*{urow[ver][0]}," if ver in urow else "x^"))
        if not any(v >= 17 for v in set(urow) | set(orow)):
            add(f"H17-{net}", f"{net} activation height of v17", None, None, kind="info",
                note="no v17 row on either side")

    # --- miner tx -----------------------------------------------------------------
    v, a = up_define(up, "HF_VERSION_REJECT_MANY_MINER_OUTPUTS")
    add("M1", "HF_VERSION_REJECT_MANY_MINER_OUTPUTS",
        our_val(ours, BLOCK_PARSE, r"HF_VERSION_REJECT_MANY_MINER_OUTPUTS\s*=\s*(\d+)"), v, anchor=a)
    v, a = up_define(up, "FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS")
    add("M2", "FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS (xmr_block_parse.hpp)",
        our_val(ours, BLOCK_PARSE, r"FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS\s*=\s*(\d+)"), v, anchor=a)
    add("M3", "FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS (digest entry 14)", kat(14, 16), v, anchor=a)
    v, a = up_val(up, BLOCKCHAIN, r"if \(hf_version >= HF_VERSION_REJECT_MANY_MINER_OUTPUTS\)\s*\{\s*CHECK_AND_ASSERT_MES\(b\.miner_tx\.vout\.size\(\) (<=) FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS",
                  conv=str)
    add("M4", "miner output ceiling compares with", our_val(ours, BLOCK_PARSE, r"return n_outputs (<=) max_miner_tx_outputs", conv=str),
        v, anchor=a)
    v, a = up_val(up, BASIC_H, r"MAX_COINBASE_VOUT_COUNT\s*=\s*(?:/\*.*?\*/)?\s*(\d+)\s*/\s*sizeof\(crypto::public_key\)",
                  conv=lambda s: int(s) // 32)
    add("M5", "MAX_COINBASE_VOUT_COUNT (parse ceiling below v17, xmr_block_parse.hpp:355)",
        our_val(ours, TX_WEIGHT, r"constexpr std::uint64_t MAX_COINBASE_VOUT_COUNT\s*=\s*([^;\n]+);"), v, anchor=a)
    v, a = up_val(up, BASIC_H, r"VARIANT_TAG\(binary_archive,\s*cryptonote::txout_to_carrot_v1,\s*(0x[0-9a-fA-F]+)\)",
                  conv=lambda s: int(s, 16))
    add("M6", "coinbase output tag at v17 (txout_to_carrot_v1)",
        our_val(ours, TX_WEIGHT, r"TX_OUT_TO_CARROT\w*\s*=\s*(0x[0-9a-fA-F]+)", conv=lambda s: int(s, 16)), v, anchor=a,
        note="v17 coinbase must use this type; parse_coinbase_fields accepts 0x02/0x03 only (dormant: v17 is fenced)")

    # --- rct types, rings, outputs ---------------------------------------------
    v, a = up_val(up, RCT_TYPES, r"RCTTypeFcmpPlusPlus\s*=\s*(\d+)")
    add("R1", "highest rct type: ours XMR_RCT_TYPE_MAX / upstream RCTTypeFcmpPlusPlus",
        our_val(ours, HF_TABLE, r"XMR_RCT_TYPE_MAX\s*=\s*(\d+)"), v, anchor=a,
        note="dormant: the rule lookups roll v17 to v16 (hf_rules_version)")
    v, a = up_val(up, BLOCKCHAIN, r"// (from v18, allow only FCMP\+\+)", conv=str)
    add("R2", "rct type 6 (BP+/CLSAG) refused from: ours hf_rct_type_forbidden_from(6) / upstream",
        our_val(ours, HF_TABLE, r"case 6: return (\d+);\s*default: return 1;"), (18, v[1]) if v else None, anchor=a,
        note="ours 0 = never; upstream refuses non-FCMP++ from v18 (HF_VERSION_FCMP_PLUS_PLUS + 1)")
    v, a = up_val(up, BLOCKCHAIN, r"// (0 ring size is allowed at HF_VERSION_FCMP_PLUS_PLUS)", conv=str)
    add("R3", "ring size 0 (FCMP++ input) allowed at v17", None, v, kind="rule", anchor=a,
        note="hf_ring_size_allowed has no such case (dormant: fenced)")
    add("R4", "ring_size for a built legacy tx (digest entry 13)", kat(13, 16),
        up_val(up, CFG, r"^#define\s+HF_VERSION_MIN_MIXIN_(15)\s", conv=lambda s: int(s) + 1)[0],
        anchor=(CFG, r"HF_VERSION_MIN_MIXIN_15"), note="upstream: mixin 15 + 1; still legal at v17 for legacy inputs")
    v, a = up_define(up, "HF_VERSION_VIEW_TAGS")
    add("R5", "view tags from (hf_view_tags_active)", our_val(ours, HF_TABLE, r"hf_view_tags_active\(std::uint8_t version\) noexcept \{ return version >= (\d+);"), v, anchor=a)

    # --- PoW -----------------------------------------------------------------------
    v, a = up_val(up, "src/crypto/hash-def.h", r"#define\s+RX_BLOCK_VERSION\s+(\d+)")
    add("P1", "RandomX from", our_val(ours, HF_TABLE, r"hf_randomx_active\(std::uint8_t version\) noexcept \{ return version >= (\d+);"),
        v, anchor=a)
    v, a = up_define(up, "HF_VERSION_RANDOMX_V2")
    add("P2", "RandomX v2 from", None, v, kind="rule", anchor=a,
        note="ours names it only in a comment (xmr_hf_policy.hpp CORRECTION paragraph)")
    v, a = up_define(up, "HF_VERSION_POW_COMMITMENT")
    add("P3", "PoW commitment from", None, v, kind="rule", anchor=a, note="as P2")
    for i, name in ((21, "SEEDHASH_EPOCH_BLOCKS"), (22, "SEEDHASH_EPOCH_LAG")):
        v, a = up_val(up, RX_SLOW, rf"#define\s+{name}\s+(\d+)")
        add(f"K{i}", f"{name} (digest entry {i})", kat(i, 16), v, anchor=a)

    # --- the block blob and its id ----------------------------------------------
    t = up.text(BASIC_H) or ""
    m = re.search(r"if \(major_version >= HF_VERSION_FCMP_PLUS_PLUS\)\s*\{(.*?)\}", t, re.S)
    trailer = None
    if m and re.search(r"uint8_t\s+fcmp_pp_n_tree_layers;", t) and re.search(r"crypto::ec_point\s+fcmp_pp_tree_root;", t):
        fields = re.findall(r"FIELD\((\w+)\)", m.group(1))
        ec = up.find(CRYPTO_H, r"static_assert\(sizeof\(ec_point\) == (\d+)")
        sizes = {"fcmp_pp_n_tree_layers": 1, "fcmp_pp_tree_root": int(ec[0]) if ec else 32}
        trailer = (sum(sizes.get(f, 0) for f in fields), f"{BASIC_H}:{t.count(chr(10), 0, m.start()) + 1}")
    add("K24", "TRAILER bytes after tx_hashes at v17 (digest entry 24, hf17 column)", kat(24, 17), trailer,
        anchor=(BASIC_H, r"FIELD\(fcmp_pp_tree_root\)"))
    add("K24a", "TRAILER at v16 (digest entry 24, hf16 column)", kat(24, 16), (0, trailer[1]) if trailer else None,
        anchor=(BASIC_H, r"if \(major_version >= HF_VERSION_FCMP_PLUS_PLUS\)"))
    t = up.text(FMT_UTILS) or ""
    m = re.search(r"crypto::hash get_block_content_hash\(const block& b\)(.*?)// 4\. All other txs", t, re.S)
    leaves = None
    if m:
        blk = re.search(r"if \(b\.major_version >= HF_VERSION_FCMP_PLUS_PLUS\)\s*\{(.*?)\n    \}", m.group(1), re.S)
        if blk:
            n = len(re.findall(r"hashes\.(?:push_back|emplace_back)\(", blk.group(1)))
            leaves = (n, f"{FMT_UTILS}:{t.count(chr(10), 0, m.start()) + 1}")
    add("K16", "X_hf: Merkle leaves after the miner tx at v17 (digest entry 16, hf17)", kat(16, 17), leaves,
        anchor=(FMT_UTILS, r"crypto::hash get_block_content_hash"))

    # --- weights, zone, surge, fees -------------------------------------------
    v, a = up_define(up, "CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V17")
    add("K10", "ZONE at v17 (digest entry 10, hf17)", kat(10, 17), v, anchor=a)
    add("K10b", "CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V17 (pathb_params.hpp)",
        our_val(ours, PATHB_PARAMS, r"CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V17\s*=\s*(\d+)"), v, anchor=a)
    v, a = up_define(up, "CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5")
    add("K10a", "ZONE at v16 (digest entry 10, hf16)", kat(10, 16), v, anchor=a)
    v, a = up_val(up, BASIC_IMPL, r"if \(version < (HF_VERSION_2026_SCALING)\)\s*return CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5;",
                  conv=str)
    add("K10c", "zone switches at the symbol", our_val(ours, "src/impl/xmr/pathb/pathb_caps.hpp",
        r"return hf >= (HF_VERSION_FCMP_PLUS_PLUS) \? CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V17", conv=str),
        v, kind="info", anchor=a, note="both are 17 on this branch; different names")
    v, a = up_define(up, "CRYPTONOTE_SHORT_TERM_BLOCK_SURGE_FACTOR_V17")
    add("K17", "SURGE at v17 (digest entry 17, hf17)", kat(17, 17), v, anchor=a)
    v, a = up_define(up, "CRYPTONOTE_SHORT_TERM_BLOCK_SURGE_FACTOR_V10")
    add("K17a", "SURGE at v16 (digest entry 17, hf16)", kat(17, 16), v, anchor=a)
    v, a = up_define(up, "DYNAMIC_FEE_REFERENCE_TRANSACTION_WEIGHT_V17")
    add("K9", "fee reference tx weight at v17 (digest entry 9, hf17)", kat(9, 17), v, anchor=a)
    v, a = up_define(up, "DYNAMIC_FEE_REFERENCE_TRANSACTION_WEIGHT_V8")
    add("K9a", "fee reference tx weight at v16 (digest entry 9, hf16)", kat(9, 16), v, anchor=a)
    v, a = up_val(up, BLOCKCHAIN, r"if \(hf_version < (HF_VERSION_2026_SCALING)\)\s*lo -= lo / 20;", conv=str)
    add("K12", "the 0.95 fee factor stops at (digest entry 12, formula v1)",
        our_val(ours, PATHB_EMISSION, r"if \(hf >= kHf2021Scaling && hf < (HF_VERSION_CARROT)\) lo -= lo / 20;", conv=str),
        v, kind="info", anchor=a, note="both are 17 on this branch; different names")
    v, a = up_val(up, BLOCKCHAIN, r"m_current_block_cumul_weight_limit = m_current_block_cumul_weight_median \* (\d+);")
    add("K23", "block weight limit = median x (digest entry 23, formula v1)",
        our_val(ours, "src/impl/xmr/pathb/pathb_caps.hpp", r"kBlockWeightLimitPerMedian\s*=\s*(\d+);"), v, anchor=a)
    dec = up.find(CFG, r"^#define\s+CRYPTONOTE_DISPLAY_DECIMAL_POINT\s+(\d+)")
    v, a = up_val(up, CFG, r"^#define\s+PER_KB_FEE_QUANTIZATION_DECIMALS\s+(\d+)",
                  conv=lambda s: 10 ** (int(dec[0]) - int(s)) if dec else int(s))
    add("K11", "fee quantum (digest entry 11)", kat(11, 16), v, anchor=a)

    # --- digest scalars that hold at v17 unchanged -----------------------------
    for i, name in ((1, "DIFFICULTY_TARGET_V2"), (2, "DIFFICULTY_WINDOW"), (3, "DIFFICULTY_LAG"),
                    (4, "CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW"), (5, "MONEY_SUPPLY"),
                    (6, "EMISSION_SPEED_FACTOR_PER_MINUTE"), (7, "FINAL_SUBSIDY_PER_MINUTE"),
                    (18, "CRYPTONOTE_REWARD_BLOCKS_WINDOW"), (19, "CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE"),
                    (20, "BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW")):
        v, a = up_define(up, name)
        add(f"K{i}", f"{name} (digest entry {i})", kat(i, 16), v, anchor=a)

    # --- lane values with no upstream constant -----------------------------------
    for i, name in ((8, "kInputWeight"), (15, "w_min"), (25, "OUT_formula")):
        add(f"K{i}", f"{name} (digest entry {i})", kat(i, 16), None, kind="nosource")
    add("K26", "OVH at v17 (digest entry 26, hf17)", kat(26, 17), None, kind="nosource",
        note="lane coinbase layout (includes the lane's own extra nonce and merge-mining tag)")
    vt = up.find(CARROT_TYPES, r"VIEW_TAG_BYTES\{(\d+)\}")
    ja = up.find(CARROT_TYPES, r"JANUS_ANCHOR_BYTES\{(\d+)\}")
    eph = up.find(BLOCKCHAIN, r"(MAX_TX_EXTRA_SIZE \+ b\.miner_tx\.vout\.size\(\) \* 32)")
    tag = up.find(BASIC_H, r"VARIANT_TAG\(binary_archive,\s*cryptonote::txout_to_carrot_v1", group=0)
    out17 = None
    if vt and ja and eph and tag:
        out17 = (1 + 32 + int(vt[0]) + int(ja[0]) + 32, f"{CARROT_TYPES}:{vt[1].split(':')[1]}")
    add("OUT17", "OUT(17) base bytes per coinbase output (pathb_emission.hpp, behind entry 25)",
        our_val(ours, PATHB_EMISSION, r"kOutBaseHf17\s*=\s*(\d+);"), out17, anchor=(CARROT_TYPES, r"VIEW_TAG_BYTES"),
        note="upstream sum: tag 1 + key 32 + view tag + janus anchor + 32 ephemeral pubkey in extra")

    # --- header version rule ---------------------------------------------------
    v, a = up_val(up, HARDFORK_CPP, r"bool HardFork::do_check\(uint8_t block_version, uint8_t voting_version\) const\s*\{\s*return (block_version == heights\[current_fork_index\]\.version\s*&& voting_version >= heights\[current_fork_index\]\.version);",
                  conv=lambda s: " ".join(s.split()))
    add("V1", "block header version rule", our_val(ours, HF_POLICY, r"(if \(major >= 8 && minor < major\))", conv=str), v,
        kind="rule", anchor=a, note="upstream: major == table version exactly, vote (minor, 0 read as 1) >= it")
    v, a = up_define(up, "CURRENT_TRANSACTION_VERSION")
    add("V2", "highest tx version understood", our_val(ours, HF_POLICY, r"tx version > (\d+)"), v, anchor=a)

    # --- every upstream HF_VERSION_* = 17 that our files never name -------------
    cfg = up.text(CFG) or ""
    ours_all = "\n".join(ours.text(f) or "" for f in OUR_FILES)
    for m in re.finditer(r"^#define\s+(HF_VERSION_\w+)\s+17\b", cfg, re.M):
        name = m.group(1)
        if name not in ours_all:
            add(f"U-{name}", f"{name} = 17", None, (17, f"{CFG}:{cfg.count(chr(10), 0, m.start()) + 1}"),
                kind="rule", anchor=(CFG, rf"^#define\s+{name}\s+17"), note="not named in our files")
    return rows


def status(r):
    if r.kind == "nosource":
        return "NO-SOURCE"
    if r.ours is None and r.theirs is None:
        return "NONE"
    if r.ours is None:
        return "UPSTREAM-ONLY"
    if r.theirs is None:
        return "OURS-ONLY"
    if r.kind in ("info", "rule"):
        return "SHOWN"
    return "EQUAL" if r.ours[0] == r.theirs[0] else "DIFF"


def fmt(x):
    return "-" if x is None else f"{x[0]} ({x[1]})"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--c2pool", required=True)
    ap.add_argument("--c2pool-ref")
    ap.add_argument("--monero", required=True)
    ap.add_argument("--monero-ref")
    ap.add_argument("--also-ref", action="append", default=[])
    a = ap.parse_args(argv)

    ours = Side("ours", a.c2pool, a.c2pool_ref)
    up = Side("upstream", a.monero, a.monero_ref)
    if ours.text(HF_TABLE) is None or up.text(CFG) is None:
        print("cannot read", HF_TABLE if ours.text(HF_TABLE) is None else CFG, file=sys.stderr)
        return 2

    print(f"ours:     {ours.label()}")
    print(f"upstream: {up.label()}")
    rows = build_rows(ours, up)
    diffs = []
    for r in rows:
        s = status(r)
        print(f"[{s}] {r.rid}  {r.what}")
        print(f"    ours:     {fmt(r.ours)}")
        print(f"    upstream: {fmt(r.theirs)}")
        if r.note:
            print(f"    note:     {r.note}")
        if a.also_ref and r.anchor:
            seen = []
            for ref in a.also_ref:
                hit = up.find(r.anchor[0], r.anchor[1], group=0, ref=ref)
                seen.append(f"{ref}={'present' if hit else 'absent'}")
            print(f"    also:     {' '.join(seen)}")
        if s == "DIFF":
            diffs.append(r)
    counts = {}
    for r in rows:
        counts[status(r)] = counts.get(status(r), 0) + 1
    print("\nrows:", len(rows), " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if diffs:
        print("DIFFERENCES:")
        for r in diffs:
            print(f"  {r.rid} {r.what}: ours {fmt(r.ours)} / upstream {fmt(r.theirs)}")
    else:
        print("DIFFERENCES: none")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
