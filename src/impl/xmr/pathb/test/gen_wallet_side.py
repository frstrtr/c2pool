#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
#
# The miner's wallet, written independently: can every miner find and spend
# the payout of a pool block?
#
# Part 1 (the pool's side, from the rules alone): from fixed text labels it
# makes Monero wallets (secret spend key b, secret view key a, public keys
# B = bG and A = aG, address text) and builds the whole hf-16 miner
# transaction of a pool block from the rules in the head comment of
# src/impl/xmr/pathb/pathb_miner_tx.hpp (lines 6 to 36), CANON C07, C37 and
# K24.
#
# Part 2 (the wallet's side): it starts from the transaction's BYTES and one
# wallet's two secret keys alone, reads the transaction, finds the outputs
# that are its own (view tag first, then the key), adds up their amounts and
# computes the secret key x of each output found; x G must equal the output's
# key, which is the proof that the wallet can spend it.
#
# It prints v37_xmr_wallet_side_cases.hpp for v37_xmr_wallet_side_kat.cpp,
# which hands the same address texts to the pool's login parser and miner
# transaction builder and compares byte for byte. The verdicts and counts go
# to stderr.
#
# Sources: Monero tag v0.18.5.5 src/common/base58.cpp (base58, encode_addr,
# decode_addr), src/crypto/crypto.cpp (generate_keys, generate_key_derivation,
# derivation_to_scalar, derive_public_key, derive_secret_key,
# derive_view_tag), src/cryptonote_basic/ (txin_gen 0xff, txout_to_tagged_key
# 0x03, tx_extra tags 0x01 0x02 0x03, account_base::generate: a =
# sc_reduce32(keccak(b))); address prefixes and the unlock window 60 from
# src/cryptonote_config.h of the same tag; the curve from RFC 8032.
#
# Python 3 standard library only, integers only. No randomness: every key
# comes from a fixed text label, so anybody can make the header again.
#
# Usage: python3 gen_wallet_side.py > v37_xmr_wallet_side_cases.hpp
#        python3 gen_wallet_side.py --jobs 1 > ...   (single process)

import multiprocessing
import os
import sys

# ---------------------------------------------------------------------------
# Keccak-256 (the original Keccak padding 0x01, Monero's cn_fast_hash).
# The permutation works on K independent states at once: lane j of hash k
# sits in bits 64k..64k+63 of one Python integer, so XOR, AND and NOT act
# lane-wise, and a rotation is two shifts and two masks. K = 1 is the plain
# hash.
# ---------------------------------------------------------------------------

M64 = (1 << 64) - 1
RATE = 136


def _keccak_constants():
    # rotation offsets and round constants from their definitions
    # (Keccak reference, sections 2.3.2 and 2.3.5), not from a table
    rot = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rot[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    state = 1

    def rc_bit():
        nonlocal state
        out = state & 1
        state <<= 1
        if state & 0x100:
            state ^= 0x171
        return out

    rcs = []
    for _ in range(24):
        c = 0
        for j in range(7):
            if rc_bit():
                c |= 1 << ((1 << j) - 1)
        rcs.append(c)
    return rot, rcs


ROT, RC = _keccak_constants()
# pi: B[y][2x+3y] = rot(A[x][y]); flatten as index x + 5y
PI_SRC = []
for _x in range(5):
    for _y in range(5):
        PI_SRC.append((_x + 5 * _y, _y + 5 * ((2 * _x + 3 * _y) % 5), ROT[_x][_y]))

_MASKS = {}


def _masks(k):
    m = _MASKS.get(k)
    if m is None:
        rep = 0
        for i in range(k):
            rep |= 1 << (64 * i)
        hi = [rep * ((M64 << n) & M64) for n in range(64)]
        lo = [rep * ((1 << n) - 1) for n in range(64)]
        m = (rep, rep * M64, hi, lo, [c * rep for c in RC])
        _MASKS[k] = m
    return m


def keccak_f(a, k):
    """Keccak-f[1600] on 25 lanes, each holding K states."""
    rep, allm, hi, lo, rcs = _masks(k)

    def rot(v, n):
        if n == 0:
            return v
        return ((v << n) & hi[n]) | ((v >> (64 - n)) & lo[n])

    b = [0] * 25
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            a[i] ^= d[i % 5]
        for src, dst, n in PI_SRC:
            b[dst] = rot(a[src], n)
        for y in range(0, 25, 5):
            b0, b1, b2, b3, b4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            a[y] = b0 ^ ((b1 ^ allm) & b2)
            a[y + 1] = b1 ^ ((b2 ^ allm) & b3)
            a[y + 2] = b2 ^ ((b3 ^ allm) & b4)
            a[y + 3] = b3 ^ ((b4 ^ allm) & b0)
            a[y + 4] = b4 ^ ((b0 ^ allm) & b1)
        a[0] ^= rcs[rnd]
    return a


def keccak256(data):
    data = bytes(data)
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE:
        padded.append(0)
    padded[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(padded), RATE):
        blk = padded[off:off + RATE]
        for j in range(RATE // 8):
            a[j] ^= int.from_bytes(blk[8 * j:8 * j + 8], "little")
        keccak_f(a, 1)
    out = b"".join(a[j].to_bytes(8, "little") for j in range(4))
    return out


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032, section 5.1), integers only
# ---------------------------------------------------------------------------

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D_CURVE = (-121665 * pow(121666, P - 2, P)) % P
D2 = (2 * D_CURVE) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D_CURVE * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


GY = 4 * pow(5, P - 2, P) % P
GX = _recover_x(GY, 0)
G = (GX, GY, 1, GX * GY % P)
IDENT = (0, 1, 1, 0)


def pt_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * D2 * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def pt_double(p):
    x1, y1, z1, _ = p
    a = x1 * x1 % P
    b = y1 * y1 % P
    c = 2 * z1 * z1 % P
    h = a + b
    e = h - (x1 + y1) * (x1 + y1)
    g = a - b
    f = c + g
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def pt_mul(s, p):
    """s P for any point P (4-bit window)."""
    tbl = [IDENT, p]
    for _ in range(14):
        tbl.append(pt_add(tbl[-1], p))
    q = IDENT
    for shift in range(252, -1, -4):
        q = pt_double(pt_double(pt_double(pt_double(q))))
        q = pt_add(q, tbl[(s >> shift) & 15])
    return q


_BASE = None


def _base_table():
    global _BASE
    if _BASE is None:
        rows = []
        q = G
        for _ in range(64):
            row = [IDENT, q]
            for _ in range(14):
                row.append(pt_add(row[-1], q))
            rows.append(row)
            q = pt_double(pt_double(pt_double(pt_double(q))))
        _BASE = rows
    return _BASE


def pt_mul_base(s):
    """s G with a fixed table of j 16^i G."""
    rows = _base_table()
    q = IDENT
    for i in range(64):
        q = pt_add(q, rows[i][(s >> (4 * i)) & 15])
    return q


def pt_encode(p):
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    x = x * zi % P
    y = y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def pt_decode(s):
    """RFC 8032 5.1.3; None when the 32 bytes are not a point."""
    if len(s) != 32:
        return None
    v = int.from_bytes(s, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def pt_equal_affine(p, xy):
    """p (projective) equals the affine point xy, without an inversion."""
    x, y, z, _ = p
    return (x - xy[0] * z) % P == 0 and (y - xy[1] * z) % P == 0


def sc_reduce32(h):
    return int.from_bytes(h, "little") % L


def hash_to_scalar(data):
    return sc_reduce32(keccak256(data))


def sc_bytes(s):
    return s.to_bytes(32, "little")


def _rfc8032_self_test():
    # RFC 8032, 7.1 TEST 1: the public key from the secret key (SHA-512 of
    # the secret, clamped), which checks the curve, G and pt_mul_base.
    import hashlib
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = pt_encode(pt_mul_base(a))
    assert pk.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk.hex()
    assert pt_encode(pt_mul(a, G)) == pk
    assert pt_encode(pt_mul(L, G)) == pt_encode(IDENT)
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


# ---------------------------------------------------------------------------
# varint, base58, addresses
# ---------------------------------------------------------------------------


def varint(n):
    assert n >= 0
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_varint(buf, pos):
    n = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varint runs past the end")
        b = buf[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return n, pos
        if shift > 63:
            raise ValueError("varint too long")


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ENC_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]


def b58_encode(data):
    out = []
    for off in range(0, len(data), 8):
        blk = data[off:off + 8]
        num = int.from_bytes(blk, "big")
        width = ENC_SIZES[len(blk)]
        chars = ["1"] * width
        i = width - 1
        while num:
            num, rem = divmod(num, 58)
            chars[i] = B58[rem]
            i -= 1
        out.append("".join(chars))
    return "".join(out)


def b58_decode(text):
    full, last = divmod(len(text), 11)
    if last not in ENC_SIZES:
        return None
    out = bytearray()
    for off in range(0, len(text), 11):
        blk = text[off:off + 11]
        size = ENC_SIZES.index(len(blk))
        num = 0
        for ch in blk:
            d = B58.find(ch)
            if d < 0:
                return None
            num = num * 58 + d
        if num >= (1 << (8 * size)):
            return None
        out += num.to_bytes(size, "big")
    return bytes(out)


NETS = {
    # net: (standard, integrated, subaddress) prefix, cryptonote_config.h
    "mainnet": (18, 19, 42),
    "testnet": (53, 54, 63),
    "stagenet": (24, 25, 36),
}


def encode_addr(tag, data):
    buf = varint(tag) + data
    return b58_encode(buf + keccak256(buf)[:4])


def decode_addr(text):
    """Monero decode_addr: (tag, data) or a reason string."""
    raw = b58_decode(text)
    if raw is None:
        return "base58"
    if len(raw) <= 4:
        return "short"
    body, chk = raw[:-4], raw[-4:]
    if keccak256(body)[:4] != chk:
        return "checksum"
    try:
        tag, pos = read_varint(body, 0)
    except ValueError:
        return "prefix"
    return tag, body[pos:]


def wallet_reads_address(text):
    """What a standard-address payee must pass: (net, B, A) or a reason."""
    r = decode_addr(text)
    if isinstance(r, str):
        return r
    tag, data = r
    for net, (std, integ, sub) in NETS.items():
        if tag == std:
            if len(data) != 64:
                return "length"
            spend, view = data[:32], data[32:]
            if pt_decode(spend) is None:
                return "spend key not a point"
            if pt_decode(view) is None:
                return "view key not a point"
            return net, spend, view
        if tag == integ:
            return "integrated"
        if tag == sub:
            return "subaddress"
    return "prefix"


class Wallet:
    """b = sc_reduce32(keccak(label text)); a = sc_reduce32(keccak(b))."""

    def __init__(self, label, net="mainnet"):
        self.label = label
        self.net = net
        self.b = hash_to_scalar(b"c2pool-wallet-side-kat/spend/" + label.encode())
        self.a = hash_to_scalar(sc_bytes(self.b))
        self.B = pt_encode(pt_mul_base(self.b))
        self.A = pt_encode(pt_mul_base(self.a))
        self.address = encode_addr(NETS[net][0], self.B + self.A)
        self.ident = self.B + self.A


# ---------------------------------------------------------------------------
# Part 1: the miner transaction (pool's side, from the rules)
# ---------------------------------------------------------------------------

UNLOCK_WINDOW = 60  # CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW
TXKEY_DOMAIN = b"c2pool-v37-xmr-txkey-v3"


def label_bytes(kind, label, n=32):
    out = b""
    i = 0
    while len(out) < n:
        out += keccak256(b"c2pool-wallet-side-kat/" + kind.encode() + b"/" + label.encode() + bytes([i]))
        i += 1
    return out[:n]


def tx_secret(pool_id, tip, prev_id, h):
    return sc_reduce32(keccak256(TXKEY_DOMAIN + pool_id + tip + prev_id + varint(h)))


def pbx1_extra(r_pub, nonce, mm_root):
    assert len(r_pub) == 32 and len(nonce) == 4 and len(mm_root) == 32
    ex = b"\x01" + r_pub + b"\x02\x04" + nonce + b"\x03\x21\x00" + mm_root
    assert len(ex) == 74
    return ex


def out_key(r, A, B, i):
    """P_i = H_s(8 r A || varint(i)) G + B; vt_i = keccak("view_tag" || D || varint(i))[0]."""
    d = pt_encode(pt_double(pt_double(pt_double(pt_mul(r, pt_decode(A))))))
    s = hash_to_scalar(d + varint(i))
    p = pt_encode(pt_add(pt_mul_base(s), pt_decode(B)))
    vt = keccak256(b"view_tag" + d + varint(i))[0]
    return p, vt


def build_miner_tx(payees, h, pool_id, tip, prev_id, nonce, mm_root):
    """payees: [(Wallet, amount)] in output order. Returns a dict."""
    r = tx_secret(pool_id, tip, prev_id, h)
    r_pub = pt_encode(pt_mul_base(r))
    head = varint(2) + varint(h + UNLOCK_WINDOW) + varint(1) + b"\xff" + varint(h) + varint(len(payees))
    outs = []
    body = bytearray()
    for i, (w, q) in enumerate(payees):
        p, vt = out_key(r, w.A, w.B, i)
        outs.append((p, vt, q))
        body += varint(q) + b"\x03" + p + bytes([vt])
    extra = pbx1_extra(r_pub, nonce, mm_root)
    tail = varint(len(extra)) + extra
    prefix = head + bytes(body) + tail
    blob = prefix + b"\x00"  # rct_signatures.type = RCTTypeNull
    prefix_hash = keccak256(prefix)
    tx_hash = keccak256(prefix_hash + keccak256(b"\x00") + bytes(32))
    return {
        "r": r, "r_pub": r_pub, "head": head, "body": bytes(body), "tail": tail,
        "prefix": prefix, "blob": blob, "outs": outs,
        "prefix_hash": prefix_hash, "tx_hash": tx_hash,
    }


# ---------------------------------------------------------------------------
# Part 2: the wallet's side, from the transaction bytes and (a, b) alone
# ---------------------------------------------------------------------------


def parse_tx(blob):
    pos = 0
    version, pos = read_varint(blob, pos)
    unlock, pos = read_varint(blob, pos)
    nin, pos = read_varint(blob, pos)
    vin = []
    for _ in range(nin):
        tag = blob[pos]
        pos += 1
        if tag != 0xFF:
            raise ValueError("not a coinbase input")
        hh, pos = read_varint(blob, pos)
        vin.append(hh)
    nout, pos = read_varint(blob, pos)
    vout = []
    for _ in range(nout):
        amount, pos = read_varint(blob, pos)
        tag = blob[pos]
        pos += 1
        if tag == 0x03:
            key, vt = blob[pos:pos + 32], blob[pos + 32]
            pos += 33
        elif tag == 0x02:
            key, vt = blob[pos:pos + 32], None
            pos += 32
        else:
            raise ValueError("unknown output type")
        vout.append((amount, bytes(key), vt))
    exlen, pos = read_varint(blob, pos)
    extra = blob[pos:pos + exlen]
    pos += exlen
    prefix_end = pos
    if version == 2:
        rct_type = blob[pos]
        pos += 1
        if rct_type != 0:
            raise ValueError("miner tx with rct type != 0")
    if pos != len(blob):
        raise ValueError("trailing bytes")
    # tx_extra: first 0x01 public key
    r_pub = None
    i = 0
    while i < len(extra):
        tag = extra[i]
        i += 1
        if tag == 0x01:
            if r_pub is None:
                r_pub = bytes(extra[i:i + 32])
            i += 32
        elif tag == 0x02:
            n = extra[i]
            i += 1 + n
        elif tag == 0x03:
            n, i = read_varint(extra, i)
            i += n
        elif tag == 0x00:
            i = len(extra)
        else:
            break
    return {"version": version, "unlock": unlock, "vin": vin, "vout": vout,
            "r_pub": r_pub, "prefix_end": prefix_end}


_LANE5 = {}


def _lane5(n):
    """Lane 5 (message bytes 40..47) of keccak("view_tag"||D||varint(i)) padded, i < n."""
    v = _LANE5.get(n)
    if v is None:
        parts = []
        for i in range(n):
            m = varint(i) + b"\x01"
            parts.append(m + bytes(8 - len(m)))
        v = int.from_bytes(b"".join(parts), "little")
        _LANE5[n] = v
    return v


def view_tags_all(d, n):
    """keccak("view_tag" || d || varint(i))[0] for i < n, n hashes in one pass."""
    assert n < 16384  # the message stays at 41 or 42 bytes: one block
    rep = _masks(n)[0]
    a = [0] * 25
    a[0] = int.from_bytes(b"view_tag", "little") * rep
    for j in range(4):
        a[1 + j] = int.from_bytes(d[8 * j:8 * j + 8], "little") * rep
    a[5] = _lane5(n)
    a[16] = (0x80 << 56) * rep
    keccak_f(a, n)
    return a[0].to_bytes(8 * n, "little")[::8]


def wallet_scan(blob, a, b, n_hint_check=None):
    """The wallet: from the bytes and its two secret keys only."""
    tx = parse_tx(blob)
    res = {"found": [], "sum": 0, "tag_hits_thrown_out": 0}
    if tx["r_pub"] is None:
        return res
    rp = pt_decode(tx["r_pub"])
    if rp is None:
        return res
    d = pt_encode(pt_double(pt_double(pt_double(pt_mul(a, rp)))))
    B = pt_decode(pt_encode(pt_mul_base(b)))
    vout = tx["vout"]
    tags = view_tags_all(d, len(vout)) if vout else b""
    for i, (amount, key, vt) in enumerate(vout):
        if vt is not None and tags[i] != vt:
            continue
        s = hash_to_scalar(d + varint(i))
        cand = pt_add(pt_mul_base(s), B)
        kp = pt_decode(key)
        if kp is None or not pt_equal_affine(cand, (kp[0], kp[1])):
            res["tag_hits_thrown_out"] += 1
            continue
        x = (s + b) % L  # derive_secret_key
        spendable = pt_encode(pt_mul_base(x)) == key
        res["found"].append((i, amount, spendable))
        res["sum"] += amount
    return res


def _scan_job(args):
    blob, a, b = args
    return wallet_scan(blob, a, b)


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

COUNT_GROUP = [1, 2, 16, 127, 128, 129, 300, 3747]
REAL_HEIGHT = 3769987


def amount_for(label):
    # deterministic amounts of a realistic size: up to ~1.2 XMR
    return int.from_bytes(keccak256(b"c2pool-wallet-side-kat/amount/" + label.encode())[:8], "little") % 1200000000000


def ctx_for(label):
    return {
        "pool_id": label_bytes("pool_id", label),
        "tip": label_bytes("tip", label),
        "prev_id": label_bytes("prev_id", label),
        "nonce": label_bytes("nonce", label, 4),
        "mm_root": label_bytes("mm_root", label),
    }


def make_cases():
    wallets = {}

    def W(label, net="mainnet"):
        key = (label, net)
        if key not in wallets:
            wallets[key] = Wallet(label, net)
        return wallets[key]

    cases = []
    # payee counts: one block context, payee i = wallet "payee-i"; the
    # smaller cases are the first n payees of the same list
    pool = [W("payee-%d" % i) for i in range(max(COUNT_GROUP))]
    pool_amounts = [amount_for("payee-%d" % i) for i in range(len(pool))]
    gctx = ctx_for("count-group")
    for n in COUNT_GROUP:
        cases.append({"name": "payees_%d" % n, "group": "count", "h": REAL_HEIGHT, "ctx": gctx,
                      "payees": [(pool[i], pool_amounts[i]) for i in range(n)]})
    # heights where varint(h) or varint(h + 60) grows by a byte
    trio = [W("height-a"), W("height-b"), W("height-c")]
    for h in [67, 68, 127, 128, 16323, 16324, 16383, 16384, 2097091, 2097092,
              2097151, 2097152, REAL_HEIGHT]:
        cases.append({"name": "height_%d" % h, "group": None, "h": h, "ctx": ctx_for("height-%d" % h),
                      "payees": [(trio[0], 1000), (trio[1], 2000000), (trio[2], 300000000000)]})
    # amounts
    amts = [0, 1, 127, 128, 600000000000, 2 ** 32 + 1, 2 ** 32 * 1000 + 12345]
    cases.append({"name": "amounts", "group": None, "h": REAL_HEIGHT, "ctx": ctx_for("amounts"),
                  "payees": [(W("amount-%d" % i), q) for i, q in enumerate(amts)]})
    # the same wallet twice in one block (outputs 0 and 2)
    tw, other = W("twice"), W("twice-other")
    cases.append({"name": "same_wallet_twice", "group": None, "h": REAL_HEIGHT, "ctx": ctx_for("twice"),
                  "payees": [(tw, 111111111111), (other, 222222222222), (tw, 333333333333)]})
    # stagenet and testnet standard addresses as payees
    for net in ["stagenet", "testnet"]:
        cases.append({"name": "net_" + net, "group": None, "h": 1500000, "ctx": ctx_for("net-" + net),
                      "payees": [(W("net-a", net), 5000000000), (W("net-b", net), 7000000000)]})
    return cases


def address_cases():
    """Login texts: (name, text, net, python verdict)."""
    out = []
    for net in ["mainnet", "stagenet", "testnet"]:
        w = Wallet("addr-ok", net)
        out.append(("standard_" + net, w.address, net))
    w = Wallet("addr-refuse")
    std, integ, sub = NETS["mainnet"]
    out.append(("subaddress_mainnet", encode_addr(sub, w.B + w.A), "mainnet"))
    out.append(("integrated_mainnet", encode_addr(integ, w.B + w.A + label_bytes("payment_id", "x", 8)), "mainnet"))
    good = w.address
    pos = 40
    ch = good[pos]
    repl = B58[(B58.index(ch) + 1) % 58]
    out.append(("one_letter_changed", good[:pos] + repl + good[pos + 1:], "mainnet"))
    out.append(("one_letter_missing", good[:pos] + good[pos + 1:], "mainnet"))
    # a spend key that is not a point of the curve, with a correct checksum:
    # the first y (from a label) for which x^2 = (y^2-1)/(dy^2+1) has no root
    ctr = 0
    while True:
        y = int.from_bytes(label_bytes("not-a-point", str(ctr)), "little") & ((1 << 255) - 1)
        if y < P and _recover_x(y, 0) is None:
            break
        ctr += 1
    bad_spend = y.to_bytes(32, "little")
    out.append(("spend_key_not_on_curve", encode_addr(std, bad_spend + w.A), "mainnet"))
    out.append(("view_key_not_on_curve", encode_addr(std, w.B + bad_spend), "mainnet"))
    out.append(("stagenet_on_mainnet", Wallet("addr-ok", "stagenet").address, "mainnet"))
    res = []
    for name, text, net in out:
        v = wallet_reads_address(text)
        if isinstance(v, str):
            verdict = "refuse: " + v
        elif v[0] != net:
            verdict = "refuse: network " + v[0]
        else:
            verdict = "accept"
        res.append((name, text, net, verdict))
    return res


# ---------------------------------------------------------------------------
# main: build, scan with every wallet and a stranger, emit the header
# ---------------------------------------------------------------------------


def hx(b):
    return bytes(b).hex()


def c_str_lines(s, width=96, indent="    "):
    return "\n".join(indent + '"' + s[i:i + width] + '"' for i in range(0, len(s), width)) or indent + '""'


def main(argv):
    jobs = os.cpu_count() or 1
    if "--jobs" in argv:
        jobs = int(argv[argv.index("--jobs") + 1])
    log = sys.stderr
    _rfc8032_self_test()
    print("self-test: RFC 8032 test 1 public key, keccak256(\"\") ok", file=log)

    cases = make_cases()
    stranger = Wallet("stranger")
    built = []
    for c in cases:
        t = build_miner_tx(c["payees"], c["h"], c["ctx"]["pool_id"], c["ctx"]["tip"], c["ctx"]["prev_id"],
                           c["ctx"]["nonce"], c["ctx"]["mm_root"])
        built.append(t)
    # the count group shares one context: case n is the first n outputs of
    # the largest, with its own count varint
    big = built[len(COUNT_GROUP) - 1]
    for k, n in enumerate(COUNT_GROUP):
        t = built[k]
        assert t["body"] == big["body"][:len(t["body"])] and t["tail"] == big["tail"]
        assert t["outs"] == big["outs"][:n]

    # every distinct wallet of a case scans it, and the stranger scans all
    jobs_list = []
    owners = []
    for ci, c in enumerate(cases):
        seen = []
        for w, _ in c["payees"]:
            if w not in seen:
                seen.append(w)
        seen.append(stranger)
        for w in seen:
            jobs_list.append((built[ci]["blob"], w.a, w.b))
            owners.append((ci, w))
    _base_table()
    if jobs > 1:
        with multiprocessing.get_context("fork").Pool(jobs) as pool:
            results = pool.map(_scan_job, jobs_list, chunksize=8)
    else:
        results = [_scan_job(j) for j in jobs_list]

    ok = True
    total_thrown = 0
    total_scanned = 0
    per_case = {}
    for (ci, w), r in zip(owners, results):
        c = cases[ci]
        expect = [i for i, (pw, _) in enumerate(c["payees"]) if pw is w]
        got = [i for i, _, _ in r["found"]]
        exp_sum = sum(q for pw, q in c["payees"] if pw is w)
        good = got == expect and r["sum"] == exp_sum and all(sp for _, _, sp in r["found"])
        if w is stranger:
            good = good and not got
        if not good:
            ok = False
            print("FAIL %s wallet %s: found %s expected %s" % (c["name"], w.label, got[:8], expect[:8]), file=log)
        st = per_case.setdefault(ci, {"sum": 0, "found": 0, "thrown": 0, "wallets": 0, "stranger": None})
        if w is not stranger:
            st["sum"] += r["sum"]
            st["found"] += len(got)
            st["wallets"] += 1
        else:
            st["stranger"] = len(got)
        st["thrown"] += r["tag_hits_thrown_out"]
        total_thrown += r["tag_hits_thrown_out"]
        total_scanned += len(c["payees"]) - len(expect)
    for ci, c in enumerate(cases):
        st = per_case[ci]
        tx = parse_tx(built[ci]["blob"])
        out_sum = sum(a for a, _, _ in tx["vout"])
        if st["sum"] != out_sum or st["found"] != len(c["payees"]):
            ok = False
        print("case %-22s h=%-8d outputs=%-5d wallets=%-5d found=%-5d sum_found=%d sum_outputs=%d "
              "stranger_found=%d tag_hits_thrown_out=%d spendable=all"
              % (c["name"], c["h"], len(c["payees"]), st["wallets"], st["found"], st["sum"], out_sum,
                 st["stranger"], st["thrown"]), file=log)
    print("view tags matched by chance and thrown out by the key comparison: %d of %d foreign "
          "(wallet, output) pairs = 1 in %.1f (expected about 1 in 256)"
          % (total_thrown, total_scanned, total_scanned / max(total_thrown, 1)), file=log)

    addrs = address_cases()
    for name, text, net, verdict in addrs:
        print("address %-24s %-8s python: %s" % (name, net, verdict), file=log)

    emit_header(cases, built, addrs, sys.stdout, [per_case[ci]["sum"] for ci in range(len(cases))])
    print("RESULT: %s" % ("all wallets find exactly their own outputs; every x G equals its key"
                          if ok else "FAILED"), file=log)
    return 0 if ok else 1


def emit_header(cases, built, addrs, out, sums):
    w = out.write
    w("// SPDX-License-Identifier: AGPL-3.0-or-later\n")
    w("// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)\n")
    w("// This file is part of c2pool and is distributed under the terms of the GNU\n")
    w("// Affero General Public License, version 3 or (at your option) any later\n")
    w("// version. See COPYING in the repository root.\n")
    w("// ---------------------------------------------------------------------------\n")
    w("// GENERATED by gen_wallet_side.py; do not edit. Regenerate with\n")
    w("//   python3 src/impl/xmr/pathb/test/gen_wallet_side.py > src/impl/xmr/pathb/test/v37_xmr_wallet_side_cases.hpp\n")
    w("// Cases of v37_xmr_wallet_side_kat: wallets from fixed labels, the miner tx\n")
    w("// the wallet side expects (keys, view tags, prefix bytes, hashes), and login\n")
    w("// texts with the verdict of an independent reading.\n")
    w("// ---------------------------------------------------------------------------\n")
    w("#pragma once\n\n#include <cstddef>\n#include <cstdint>\n\n")
    w("namespace v37_xmr_wallet_side {\n\n")
    # wallets
    order = []
    for c in cases:
        for pw, _ in c["payees"]:
            if pw not in order:
                order.append(pw)
    widx = {id(x): i for i, x in enumerate(order)}
    w("struct Wallet { const char* label; const char* net; const char* address; };\n")
    w("inline constexpr Wallet kWallets[] = {\n")
    for x in order:
        w('    {"%s", "%s", "%s"},\n' % (x.label, x.net, x.address))
    w("};\n\n")
    # payees and expected outputs; the count group shares one list
    w("// one row per output, in output order: wallet index and amount (the inputs);\n")
    w("// the expected one-time key and view tag of output i are in the prefix bytes\n")
    w("struct Out { std::uint32_t wallet; std::uint64_t amount; };\n")
    w("inline constexpr Out kOuts[] = {\n")
    offs = {}
    off = 0
    for ci, c in enumerate(cases):
        if c["group"] == "count" and "count" in offs:
            continue
        if c["group"] == "count":
            src_ci = ci + len(COUNT_GROUP) - 1
            c_src, t_src = cases[src_ci], built[src_ci]
            offs["count"] = off
        else:
            c_src, t_src = c, built[ci]
            offs[ci] = off
        w("    // %s\n" % ("count group (payees_1 .. payees_%d)" % COUNT_GROUP[-1] if c["group"] else c["name"]))
        for (pw, q), (p, vt, q2) in zip(c_src["payees"], t_src["outs"]):
            assert q == q2
            w("    {%d, %dull},\n" % (widx[id(pw)], q))
        off += len(c_src["payees"])
    w("};\n\n")
    # output sections (the bytes between the head and the tail of the prefix)
    w("// the outputs part of each prefix, as the wallet side wrote it\n")
    body_idx = {}
    bodies = []
    for ci, c in enumerate(cases):
        key = "count" if c["group"] == "count" else ci
        if key in body_idx:
            continue
        src = built[ci + len(COUNT_GROUP) - 1] if c["group"] == "count" else built[ci]
        body_idx[key] = len(bodies)
        bodies.append(src["body"])
    for bi, body in enumerate(bodies):
        w("inline constexpr const char kBody%d[] =\n%s;\n" % (bi, c_str_lines(hx(body))))
    w("inline constexpr const char* kBodies[] = {%s};\n\n" % ", ".join("kBody%d" % i for i in range(len(bodies))))
    w("struct Case {\n")
    w("    const char* name;\n    std::uint64_t height;\n")
    w("    const char* pool_id; const char* tip; const char* prev_id; const char* extra_nonce; const char* mm_root;\n")
    w("    std::uint32_t out_offset; std::uint32_t n_outputs;\n")
    w("    std::uint32_t body; std::uint32_t body_bytes;  // kBodies[body], first body_bytes bytes\n")
    w("    const char* tx_pub; const char* prefix_head; const char* prefix_tail;\n")
    w("    const char* prefix_hash; const char* tx_hash;\n")
    w("    std::uint64_t sum_found;  // all wallets together, from the wallet side\n")
    w("};\n")
    w("// prefix = prefix_head | kBodies[body][0 .. body_bytes) | prefix_tail\n")
    w("inline constexpr Case kCases[] = {\n")
    for ci, c in enumerate(cases):
        t = built[ci]
        key = "count" if c["group"] == "count" else ci
        cx = c["ctx"]
        w('    {"%s", %d,\n' % (c["name"], c["h"]))
        w('     "%s",\n     "%s",\n     "%s",\n     "%s",\n     "%s",\n'
          % (hx(cx["pool_id"]), hx(cx["tip"]), hx(cx["prev_id"]), hx(cx["nonce"]), hx(cx["mm_root"])))
        w("     %d, %d, %d, %d,\n" % (offs[key], len(c["payees"]), body_idx[key], len(t["body"])))
        w('     "%s",\n     "%s",\n     "%s",\n' % (hx(t["r_pub"]), hx(t["head"]), hx(t["tail"])))
        w('     "%s",\n     "%s",\n     %dull},\n' % (hx(t["prefix_hash"]), hx(t["tx_hash"]), sums[ci]))
    w("};\n\n")
    w("// login texts: the verdict of the independent reading\n")
    w("struct Login { const char* name; const char* net; const char* text; bool accept; const char* python; };\n")
    w("inline constexpr Login kLogins[] = {\n")
    for name, text, net, verdict in addrs:
        w('    {"%s", "%s", "%s", %s, "%s"},\n' % (name, net, text, "true" if verdict == "accept" else "false", verdict))
    w("};\n\n")
    w("}  // namespace v37_xmr_wallet_side\n")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
