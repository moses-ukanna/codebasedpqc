#!/usr/bin/env python3
"""
McEliece Lab: a breakable McEliece cryptosystem for classroom cryptanalysis
============================================================================

A real (but small, pure-Python) McEliece cryptosystem built on binary Goppa
codes, plus everything a class needs to attack it:

  * difficulty levels from "break it by hand" to "historic 1978 settings"
  * challenge files the lecturer can hand out (no secrets inside)
  * deliberately weak scenarios that teach real-world mistakes
  * a harness that loads YOUR attack code, times it, checks the answer
    and records a leaderboard
  * built-in baseline attacks (brute force, Prange, Lee-Brickell) to beat
  * a work estimator that predicts how hard each level is

Requires only Python 3.8+ and the standard library.

Quick start
-----------
  python mceliece_lab.py demo                         # see the system work
  python mceliece_lab.py levels                       # list levels and scenarios
  python mceliece_lab.py challenge --level 2 --out ch2.json
  python mceliece_lab.py attack --challenge ch2.json --attack my_attack.py --name Ash
  python mceliece_lab.py baseline --challenge ch2.json --method prange
  python mceliece_lab.py estimate --level 4
  python mceliece_lab.py selftest

Bit conventions (important when writing attacks)
------------------------------------------------
  * A vector of n bits is a Python int. Bit j (value 1 << j) is position j.
  * A matrix is a list of row ints. The public key is a k x n generator
    matrix G_pub: row i is public_key[i].
  * Encryption:  c = m * G_pub  XOR  e,   weight(e) = t.
    m * G_pub means: XOR together the rows i of G_pub where bit i of m is 1.
  * Your goal: recover m (k bits) or e (n bits). Either is accepted.

This is a TEACHING implementation. It is NOT constant-time, NOT audited and
uses tiny parameters on purpose. Never use it to protect real data.
"""

import argparse
import csv
import hashlib
import importlib.util
import itertools
import json
import math
try:
    import multiprocessing as mp
except ImportError:  # e.g. in the browser version
    mp = None
import os
import random
import sys
import time
import traceback

__version__ = "1.0"
FORMAT = "mceliece-lab-challenge-v1"


def popcount(x):
    """Number of 1 bits in x (the Hamming weight)."""
    return bin(x).count("1")


weight = popcount


def bits_to_str(v, n):
    """Int -> '0101...' with position 0 first."""
    return "".join("1" if (v >> j) & 1 else "0" for j in range(n))


def str_to_bits(s):
    """'0101...' (position 0 first) -> int."""
    s = s.strip()
    if not s or any(ch not in "01" for ch in s):
        raise ValueError("bit string must contain only 0 and 1")
    v = 0
    for j, ch in enumerate(s):
        if ch == "1":
            v |= 1 << j
    return v


def set_bits(v):
    """Positions of the 1 bits in v."""
    out, j = [], 0
    while v:
        if v & 1:
            out.append(j)
        v >>= 1
        j += 1
    return out


# =========================================================================
# 1. Finite field GF(2^m)
# =========================================================================
PRIMITIVE = {
    2: 0b111, 3: 0b1011, 4: 0b10011, 5: 0b100101, 6: 0b1000011,
    7: 0b10001001, 8: 0b100011101, 9: 0b1000010001, 10: 0b10000001001,
    11: 0b100000000101, 12: 0b1000001010011,
}


class GF:
    """The finite field GF(2^m), elements are ints 0 .. 2^m - 1."""

    def __init__(self, m):
        if m not in PRIMITIVE:
            raise ValueError(f"m must be between 2 and 12, got {m}")
        self.m, self.q = m, 1 << m
        q = self.q
        exp, log = [0] * (2 * q), [0] * q
        x = 1
        for i in range(q - 1):
            exp[i] = x
            log[x] = i
            x <<= 1
            if x & q:
                x ^= PRIMITIVE[m]
        if x != 1 or len(set(exp[: q - 1])) != q - 1:
            raise ValueError("polynomial is not primitive")
        for i in range(q - 1, 2 * q):
            exp[i] = exp[i - (q - 1)]
        self.exp, self.log = exp, log

    def mul(self, a, b):
        if a == 0 or b == 0:
            return 0
        return self.exp[self.log[a] + self.log[b]]

    def inv(self, a):
        if a == 0:
            raise ZeroDivisionError("0 has no inverse")
        return self.exp[(self.q - 1 - self.log[a]) % (self.q - 1)]


class PolyRing:
    """Polynomials over GF(2^m), stored as coefficient lists, lowest first."""

    def __init__(self, gf):
        self.gf = gf

    @staticmethod
    def trim(p):
        p = list(p)
        while p and p[-1] == 0:
            p.pop()
        return p

    @staticmethod
    def deg(p):
        return len(p) - 1

    def add(self, a, b):
        if len(a) < len(b):
            a, b = b, a
        r = list(a)
        for i, c in enumerate(b):
            r[i] ^= c
        return self.trim(r)

    def mul(self, a, b):
        if not a or not b:
            return []
        mul = self.gf.mul
        r = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            if x:
                for j, y in enumerate(b):
                    if y:
                        r[i + j] ^= mul(x, y)
        return self.trim(r)

    def scale(self, a, s):
        return self.trim([self.gf.mul(x, s) for x in a])

    def divmod(self, a, b):
        b = self.trim(b)
        if not b:
            raise ZeroDivisionError("polynomial division by zero")
        a = self.trim(a)
        if len(a) < len(b):
            return [], a
        inv_lead = self.gf.inv(b[-1])
        q = [0] * (len(a) - len(b) + 1)
        r = list(a)
        mul = self.gf.mul
        for shift in range(len(a) - len(b), -1, -1):
            coef = r[shift + len(b) - 1]
            if coef:
                f = mul(coef, inv_lead)
                q[shift] = f
                for i, c in enumerate(b):
                    if c:
                        r[shift + i] ^= mul(f, c)
        return self.trim(q), self.trim(r)

    def mod(self, a, b):
        return self.divmod(a, b)[1]

    def eval(self, p, x):
        r = 0
        for c in reversed(p):
            r = self.gf.mul(r, x) ^ c
        return r

    def gcd(self, a, b):
        a, b = self.trim(a), self.trim(b)
        while b:
            a, b = b, self.mod(a, b)
        return a

    def inv_mod(self, a, modulus):
        """Inverse of a modulo `modulus` (extended Euclid)."""
        r0, r1 = self.trim(modulus), self.mod(a, modulus)
        s0, s1 = [], [1]
        while r1:
            q, r = self.divmod(r0, r1)
            r0, r1 = r1, r
            s0, s1 = s1, self.add(s0, self.mul(q, s1))
        if len(r0) != 1:
            raise ValueError("not invertible")
        return self.scale(s0, self.gf.inv(r0[0]))

    def is_irreducible(self, g):
        """Ben-Or test for a monic polynomial g over GF(2^m)."""
        t = self.deg(g)
        if t < 1:
            return False
        x = [0, 1]
        h = x
        for _ in range(1, t // 2 + 1):
            for _ in range(self.gf.m):  # h = h^q mod g (q = 2^m)
                h = self.mod(self.mul(h, h), g)
            if self.deg(self.gcd(self.add(h, x), g)) > 0:
                return False
        return True


# =========================================================================
# 2. Binary matrices (rows are ints)
# =========================================================================
def vec_mat(x, rows):
    """Row vector x (int) times matrix `rows`: XOR of rows where x has a 1."""
    r, i = 0, 0
    while x:
        if x & 1:
            r ^= rows[i]
        x >>= 1
        i += 1
    return r


def rref(rows, ncols, col_order=None, track=False, max_pivots=None):
    """
    Gaussian elimination over GF(2).

    Returns (reduced_rows, pivot_columns, T). Pivots are chosen in col_order
    (default 0..ncols-1). If track=True, T[i] is an int whose bits say which
    ORIGINAL rows were XORed to make reduced_rows[i].
    """
    rows = list(rows)
    nrows = len(rows)
    T = [1 << i for i in range(nrows)] if track else None
    pivots, r = [], 0
    limit = nrows if max_pivots is None else min(nrows, max_pivots)
    for col in (col_order if col_order is not None else range(ncols)):
        if r >= limit:
            break
        bit = 1 << col
        piv = next((i for i in range(r, nrows) if rows[i] & bit), None)
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        if track:
            T[r], T[piv] = T[piv], T[r]
        pr = rows[r]
        for i in range(nrows):
            if i != r and rows[i] & bit:
                rows[i] ^= pr
                if track:
                    T[i] ^= T[r]
        pivots.append(col)
        r += 1
    return rows, pivots, T


def rank(rows, ncols):
    return len(rref(rows, ncols)[1])


def nullspace(rows, ncols):
    """Basis (list of ints) of {v : every row of `rows` has even overlap with v}."""
    R, piv, _ = rref(rows, ncols)
    R = R[: len(piv)]
    pset = set(piv)
    basis = []
    for f in range(ncols):
        if f in pset:
            continue
        v = 1 << f
        for i, p in enumerate(piv):
            if (R[i] >> f) & 1:
                v |= 1 << p
        basis.append(v)
    return basis


def parity_check_from_generator(G, n):
    """Parity-check matrix H (rows) for the code generated by G: H * c = 0."""
    return nullspace(G, n)


def is_codeword(v, H):
    """True if v satisfies every parity check in H."""
    return all(popcount(h & v) % 2 == 0 for h in H)


def solve_message(G, n, codeword):
    """Find m with m * G == codeword (G full rank). Returns None if impossible."""
    R, piv, T = rref(G, n, track=True)
    x = 0
    cand = 0
    for i, p in enumerate(piv):
        if (codeword >> p) & 1:
            x ^= T[i]
            cand ^= R[i]
    return x if cand == codeword else None


def permute(v, perm):
    """Move bit j to position perm[j]."""
    out = 0
    for j in set_bits(v):
        out |= 1 << perm[j]
    return out


def random_error(n, t, rng):
    e = 0
    for j in rng.sample(range(n), t):
        e |= 1 << j
    return e


def error_from_seed(seed, n, t):
    """The (deliberately weak) error generator used in the 'weak-rng' scenario."""
    return random_error(n, t, random.Random(seed))


# =========================================================================
# 3. Binary Goppa codes and McEliece
# =========================================================================
class SecretKey:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def keygen(m, n, t, rng=None, disguise=True):
    """
    Generate a McEliece key pair.

    Returns (public_rows, secret_key). public_rows is the k x n generator
    matrix G_pub = S * G * P.
    """
    rng = rng or random.SystemRandom()
    q = 1 << m
    if t < 2:
        raise ValueError("t must be at least 2")
    if n > q:
        raise ValueError(f"n must be at most 2^m = {q}")
    if m * t >= n:
        raise ValueError("m * t must be smaller than n (no room for a message)")

    gf = GF(m)
    pr = PolyRing(gf)

    # Goppa polynomial: random monic irreducible of degree t
    while True:
        g = [rng.randrange(q) for _ in range(t)] + [1]
        if g[0] and pr.is_irreducible(g):
            break
    support = rng.sample(range(q), n)

    # Binary parity-check matrix (m*t rows): H_ij = L_j^i / g(L_j), expanded to bits
    H = [0] * (m * t)
    for j, a in enumerate(support):
        v = gf.inv(pr.eval(g, a))
        for i in range(t):
            for b in range(m):
                if (v >> b) & 1:
                    H[i * m + b] |= 1 << j
            v = gf.mul(v, a)
    G = nullspace(H, n)
    k = len(G)

    g2 = pr.mul(g, g)
    inv_table = [pr.inv_mod([a, 1], g2) for a in support]  # 1/(x + L_j) mod g^2

    if disguise:
        while True:
            S = [rng.getrandbits(k) for _ in range(k)]
            _, piv, Sinv = rref(S, k, track=True)
            if len(piv) == k:
                break
        perm = list(range(n))
        rng.shuffle(perm)
    else:
        S = [1 << i for i in range(k)]
        Sinv = list(S)
        perm = list(range(n))
    perm_inv = [0] * n
    for j, p in enumerate(perm):
        perm_inv[p] = j

    SG = [vec_mat(S[i], G) for i in range(k)]
    public = [permute(r, perm) for r in SG]
    _, gpiv, gT = rref(G, n, track=True)

    sk = SecretKey(m=m, n=n, t=t, k=k, gf=gf, pr=pr, g=g, g2=g2, support=support,
                   H=H, G=G, gpiv=gpiv, gT=gT, inv_table=inv_table,
                   S=S, Sinv=Sinv, perm=perm, perm_inv=perm_inv)
    return public, sk


def goppa_decode(sk, y):
    """
    Find the error vector e (weight <= t) with y XOR e a Goppa codeword.
    Returns None if y has more than t errors (decoding failure).
    """
    pr = sk.pr
    synd = []
    for j in set_bits(y):
        synd = pr.add(synd, sk.inv_table[j])
    if not synd:
        return 0
    # Key equation sigma * S = omega (mod g^2), solved with extended Euclid
    r0, r1 = sk.g2, synd
    s0, s1 = [], [1]
    while pr.deg(r1) >= sk.t:
        quo, rem = pr.divmod(r0, r1)
        r0, r1 = r1, rem
        s0, s1 = s1, pr.add(s0, pr.mul(quo, s1))
    sigma = s1
    d = pr.deg(sigma)
    if d < 1 or d > sk.t:
        return None
    e = 0
    roots = 0
    for j, a in enumerate(sk.support):
        if pr.eval(sigma, a) == 0:
            e |= 1 << j
            roots += 1
    if roots != d or not is_codeword(y ^ e, sk.H):
        return None
    return e


def encrypt(public, m_bits, n, t, rng=None):
    """Encrypt: c = m * G_pub XOR e with a fresh random weight-t error. Returns (c, e)."""
    rng = rng or random.SystemRandom()
    e = random_error(n, t, rng)
    return vec_mat(m_bits, public) ^ e, e


def decrypt(sk, c):
    """Decrypt c. Returns (message, error) or None if decryption fails."""
    y = permute(c, sk.perm_inv)
    e = goppa_decode(sk, y)
    if e is None:
        return None
    cw = y ^ e
    x, cand = 0, 0
    for i, p in enumerate(sk.gpiv):
        if (cw >> p) & 1:
            x ^= sk.gT[i]
    m = vec_mat(x, sk.Sinv)
    return m, permute(e, sk.perm)


def kem_key(e, n):
    """Classic-McEliece-style shared key: SHA-256 of the error vector."""
    return hashlib.sha256(e.to_bytes((n + 7) // 8, "little")).hexdigest()


# =========================================================================
# 4. Levels and scenarios
# =========================================================================
LEVELS = {
    0: dict(m=4, n=16, t=2, name="Warm-up", note="Small enough to break by hand or brute force."),
    1: dict(m=5, n=32, t=3, name="Beginner", note="Brute force still works."),
    2: dict(m=6, n=64, t=4, name="Intermediate", note="Brute force needs ~600,000 tries; smarter guessing needs about 60."),
    3: dict(m=7, n=128, t=7, name="Advanced", note="Needs Information Set Decoding (Prange)."),
    4: dict(m=8, n=256, t=10, name="Expert", note="Needs a well-optimised ISD (Lee-Brickell or better)."),
    5: dict(m=9, n=512, t=20, name="Boss", note="Very hard in pure Python. Bring your best algorithm."),
    6: dict(m=10, n=1024, t=50, name="1978 original", note="McEliece's original settings. Broken in 2008 with a computer cluster."),
}

SCENARIOS = {
    "standard": "A normal McEliece ciphertext. Break it with pure decoding power (brute force, ISD).",
    "resend": "The SAME message was encrypted twice with different random errors. Compare the two ciphertexts.",
    "weak-rng": "The sender's random number generator was seeded with only 16 bits. "
                "Error positions = random.Random(seed).sample(range(n), t) with 0 <= seed < 65536 "
                "(see error_from_seed).",
    "leaky": "The public key was published in systematic form and the message was encrypted raw, "
             "without the padding real systems use. Look at the pivot positions.",
    "oracle": "You get a decryption oracle: oracle(c) says only whether a ciphertext decrypts "
              "(True/False). Live mode only. Queries are counted.",
}


_PHRASES = [
    "QUANTUM COMPUTERS FIND PATTERNS BUT RANDOM ERRORS HAVE NONE",
    "MCELIECE HAS STOOD UNBROKEN SINCE NINETEEN SEVENTY EIGHT",
    "HARVEST NOW DECRYPT LATER IS WHY WE MIGRATE TODAY",
    "THE ERRORS ARE THE LOCK AND THE GOPPA CODE IS THE KEY",
    "NEVER SEND A RAW MESSAGE THROUGH A SYSTEMATIC PUBLIC KEY",
]


def _random_text(nchars, rng):
    s = " ".join(rng.sample(_PHRASES, len(_PHRASES)))
    start = rng.randrange(0, max(1, len(s) - nchars))
    return s[start:start + nchars]


def text_to_bits(text, k):
    """ASCII text -> message int (bit 8*i+b is bit b of character i)."""
    v = 0
    for i, ch in enumerate(text.encode("ascii")):
        v |= ch << (8 * i)
    if v >> k:
        raise ValueError("text too long for k bits")
    return v


def bits_to_text(v, k):
    """Message int -> ASCII text (non-printable bytes shown as '?')."""
    out = []
    for i in range(k // 8):
        b = (v >> (8 * i)) & 0xFF
        out.append(chr(b) if 32 <= b < 127 else "?")
    return "".join(out)


def _hex(v):
    return format(v, "x")


def _unhex(s):
    return int(s, 16)


def build_challenge(level=None, scenario="standard", rng=None, params=None):
    """
    Create a challenge. Returns (public_dict, secret_dict).
    public_dict is safe to give students; secret_dict holds the answer.
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {list(SCENARIOS)}")
    rng = rng or random.SystemRandom()
    if params is None:
        if level not in LEVELS:
            raise ValueError(f"level must be one of {list(LEVELS)}")
        params = LEVELS[level]
    m, n, t = params["m"], params["n"], params["t"]
    public, sk = keygen(m, n, t, rng)
    k = sk.k
    msg = rng.getrandbits(k)
    extra = {}
    ciphertexts = []

    if scenario in ("standard", "oracle"):
        e = random_error(n, t, rng)
        ciphertexts = [vec_mat(msg, public) ^ e]
        errors = [e]
    elif scenario == "resend":
        e1, e2 = random_error(n, t, rng), random_error(n, t, rng)
        cw = vec_mat(msg, public)
        ciphertexts, errors = [cw ^ e1, cw ^ e2], [e1, e2]
    elif scenario == "weak-rng":
        seed = rng.randrange(1 << 16)
        e = error_from_seed(seed, n, t)
        ciphertexts, errors = [vec_mat(msg, public) ^ e], [e]
        extra["seed_bits"] = 16
    elif scenario == "leaky":
        R, piv, _ = rref(public, n)
        public = R[:k]
        msg = text_to_bits(_random_text(k // 8, rng), k)
        e = random_error(n, t, rng)
        ciphertexts, errors = [vec_mat(msg, public) ^ e], [e]
        extra["pivots"] = piv
        extra["message_format"] = ("ASCII text, 8 bits per character; message bit 8*i+b is bit b of "
                                   "character i (use bits_to_text). Leftover bits are 0.")
    salt = _hex(rng.getrandbits(128))
    pub = {
        "format": FORMAT,
        "version": __version__,
        "level": level,
        "scenario": scenario,
        "description": SCENARIOS[scenario],
        "params": {"m": m, "n": n, "k": k, "t": t},
        "public_key": [_hex(r) for r in public],
        "ciphertexts": [_hex(c) for c in ciphertexts],
        "extra": extra,
        "answer_check": {"salt": salt, "sha256": _answer_hash(salt, msg, k)},
    }
    secret = {"message": bits_to_str(msg, k), "errors": [bits_to_str(e, n) for e in errors],
              "kem_key": kem_key(errors[0], n), "_sk": sk}
    return pub, secret


def _answer_hash(salt, msg, k):
    return hashlib.sha256((salt + ":" + bits_to_str(msg, k)).encode()).hexdigest()


class Challenge:
    """What your attack function receives."""

    def __init__(self, d, oracle=None):
        if d.get("format") != FORMAT:
            raise ValueError("not a McEliece Lab challenge file")
        p = d["params"]
        self.m, self.n, self.k, self.t = p["m"], p["n"], p["k"], p["t"]
        self.level = d.get("level")
        self.scenario = d["scenario"]
        self.description = d.get("description", "")
        self.public_key = [_unhex(r) for r in d["public_key"]]
        self.ciphertexts = [_unhex(c) for c in d["ciphertexts"]]
        self.ciphertext = self.ciphertexts[0]
        self.extra = d.get("extra", {})
        self.oracle = oracle
        self._raw = d

    def __repr__(self):
        return (f"<Challenge level={self.level} scenario={self.scenario} "
                f"n={self.n} k={self.k} t={self.t}>")


def load_challenge(path, oracle=None):
    with open(path) as f:
        return Challenge(json.load(f), oracle)


def normalise_answer(answer, ch):
    """
    Accepts: an int message, a '0101' message string, a list of bits,
    or a dict {"message": ...} / {"error": ...}. Returns the message int or None.
    """
    def to_int(v, length):
        if isinstance(v, bool):
            raise ValueError("bad answer type")
        if isinstance(v, int):
            return v
        if isinstance(v, str):
            return str_to_bits(v)
        if isinstance(v, (list, tuple)):
            return str_to_bits("".join(str(int(b)) for b in v))
        raise ValueError(f"cannot read answer of type {type(v).__name__}")

    if answer is None:
        return None
    if isinstance(answer, dict):
        if "message" in answer:
            return to_int(answer["message"], ch.k)
        if "error" in answer:
            e = to_int(answer["error"], ch.n)
            if popcount(e) > ch.t:
                return None
            return solve_message(ch.public_key, ch.n, ch.ciphertext ^ e)
        raise ValueError("answer dict needs a 'message' or 'error' key")
    return to_int(answer, ch.k)


def check_answer(ch, message):
    if message is None or message < 0 or message >> ch.k:
        return False
    ac = ch._raw["answer_check"]
    return _answer_hash(ac["salt"], message, ch.k) == ac["sha256"]


# =========================================================================
# 5. Baseline attacks (beat these!)
# =========================================================================
def brute_force(ch, max_seconds=60):
    """Try every error pattern of weight t. Fine for levels 0-1."""
    H = parity_check_from_generator(ch.public_key, ch.n)
    c, start = ch.ciphertext, time.time()
    for idx, pos in enumerate(itertools.combinations(range(ch.n), ch.t)):
        e = 0
        for p in pos:
            e |= 1 << p
        if is_codeword(c ^ e, H):
            return solve_message(ch.public_key, ch.n, c ^ e), idx + 1
        if idx % 2000 == 0 and time.time() - start > max_seconds:
            return None, idx + 1
    return None, None


def prange(ch, max_seconds=60, rng=None, p=0):
    """
    Information Set Decoding. p=0 is Prange (1962); p=2 is Lee-Brickell (1988).
    Each round: pick k random columns, assume they hold few errors, solve, check weight.
    """
    rng = rng or random.Random()
    G, n, k, t, c = ch.public_key, ch.n, ch.k, ch.t, ch.ciphertext
    start, it = time.time(), 0
    cols = list(range(n))
    while time.time() - start < max_seconds:
        it += 1
        rng.shuffle(cols)
        R, piv, T = rref(G, n, col_order=cols, track=True, max_pivots=k)
        if len(piv) < k:
            continue
        cand, x = 0, 0
        for i, col in enumerate(piv):
            if (c >> col) & 1:
                cand ^= R[i]
                x ^= T[i]
        e = c ^ cand
        if popcount(e) <= t:
            return x, it
        if p >= 1:
            for i in range(k):
                if popcount(e ^ R[i]) <= t:
                    return x ^ T[i], it
        if p >= 2:
            for i in range(k):
                ei = e ^ R[i]
                for j in range(i + 1, k):
                    if popcount(ei ^ R[j]) <= t:
                        return x ^ T[i] ^ T[j], it
    return None, it


def lee_brickell(ch, max_seconds=60, rng=None):
    return prange(ch, max_seconds, rng, p=2)


# =========================================================================
# 6. Work estimates
# =========================================================================
def log2comb(n, k):
    if k < 0 or k > n:
        return float("-inf")
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2)


def estimate(n, k, t):
    brute = log2comb(n, t)
    prob0 = 2 ** (log2comb(n - t, k) - log2comb(n, k))
    prob2 = sum(2 ** (log2comb(k, i) + log2comb(n - k, t - i) - log2comb(n, t)) for i in range(0, 3))
    return {"brute_force_log2": brute,
            "prange_iterations_log2": -math.log2(prob0),
            "lee_brickell_iterations_log2": -math.log2(prob2)}


def _fmt_seconds(s):
    if s < 120:
        return f"{s:.1f} seconds"
    if s < 7200:
        return f"{s/60:.1f} minutes"
    if s < 172800:
        return f"{s/3600:.1f} hours"
    if s < 63115200:
        return f"{s/86400:.1f} days"
    y = s / 31557600
    return f"{y:.3g} years"


# =========================================================================
# 7. Attack harness (runs student code in a separate process)
# =========================================================================
def _attack_worker(attack_path, pub_dict, conn, use_oracle):
    try:
        sys.stdout.reconfigure(line_buffering=True)  # students see their prints live
    except AttributeError:
        pass
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        spec = importlib.util.spec_from_file_location("student_attack", attack_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not hasattr(mod, "attack"):
            raise AttributeError("your file must define a function attack(ch)")

        oracle = None
        if use_oracle:
            def oracle(ciphertext):
                conn.send(("oracle", int(ciphertext)))
                reply = conn.recv()
                if reply == "limit":
                    raise RuntimeError("oracle query limit reached")
                return reply

        ch = Challenge(pub_dict, oracle)
        answer = mod.attack(ch)
        sys.stdout.flush()
        conn.send(("result", answer))
    except BaseException:
        sys.stdout.flush()
        conn.send(("error", traceback.format_exc()))


def run_attack(attack_path, pub_dict, secret=None, time_limit=300, query_limit=None):
    """Run attack(ch) from attack_path with a time limit. Returns a result dict."""
    if not os.path.isfile(attack_path):
        raise FileNotFoundError(attack_path)
    use_oracle = pub_dict["scenario"] == "oracle"
    if use_oracle and secret is None:
        raise ValueError("the oracle scenario only runs live (use --level, not --challenge)")
    n = pub_dict["params"]["n"]
    query_limit = query_limit or 20 * n
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=_attack_worker, args=(os.path.abspath(attack_path), pub_dict, child, use_oracle))
    start = time.time()
    proc.start()
    queries, outcome, answer, err = 0, "timeout", None, None
    try:
        while time.time() - start < time_limit:
            if parent.poll(0.05):
                kind, payload = parent.recv()
                if kind == "oracle":
                    queries += 1
                    if queries > query_limit:
                        parent.send("limit")
                    else:
                        parent.send(decrypt(secret["_sk"], payload) is not None)
                elif kind == "result":
                    outcome, answer = "answered", payload
                    break
                else:
                    outcome, err = "crashed", payload
                    break
            elif not proc.is_alive() and not parent.poll():
                outcome, err = "crashed", "attack process exited without an answer"
                break
    finally:
        elapsed = time.time() - start
        if proc.is_alive():
            proc.terminate()
        proc.join(2)

    ch = Challenge(pub_dict)
    success = False
    if outcome == "answered":
        try:
            msg = normalise_answer(answer, ch)
            success = check_answer(ch, msg)
        except Exception as e:  # bad answer format
            err = f"could not read your answer: {e}"
    return {"outcome": outcome, "success": success, "seconds": elapsed,
            "oracle_queries": queries, "error": err}


def _record(path, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)


# =========================================================================
# 8. Command line
# =========================================================================
def cmd_demo(args):
    rng = random.Random(args.seed)
    p = LEVELS[args.level]
    print(f"\n=== McEliece Lab demo: level {args.level} ({p['name']}) ===\n")
    t0 = time.time()
    public, sk = keygen(p["m"], p["n"], p["t"], rng)
    n, k, t = sk.n, sk.k, sk.t
    print(f"Key generated in {time.time()-t0:.2f}s:  n={n} bits per codeword, k={k} message bits, t={t} errors")
    print(f"Secret Goppa polynomial g(x) has degree {len(sk.g)-1} over GF(2^{sk.m})")
    if n <= 32:
        print("\nPublic key (each row is one row of the disguised generator matrix):")
        for r in public:
            print("   ", bits_to_str(r, n))
    msg = rng.getrandbits(k)
    e = random_error(n, t, rng)
    c = vec_mat(msg, public) ^ e
    print(f"\nMessage   m = {bits_to_str(msg, k)}")
    print(f"Error     e = {bits_to_str(e, n)}   (weight {popcount(e)}, added on purpose)")
    print(f"Ciphertext c = m*G_pub + e = {bits_to_str(c, n) if n <= 64 else _hex(c)}")
    res = decrypt(sk, c)
    print(f"\nAlice decrypts with her secret key -> m = {bits_to_str(res[0], k)}  "
          f"{'MATCH' if res[0] == msg else 'MISMATCH'}")
    print(f"Shared KEM key (SHA-256 of e): {kem_key(e, n)[:32]}...")
    bad = c ^ (1 << next(j for j in range(n) if not (e >> j) & 1))
    print(f"With {t+1} errors, decryption {'fails' if decrypt(sk, bad) is None else 'unexpectedly works'} "
          f"(the decoder can only fix t={t}).")
    est = estimate(n, k, t)
    print(f"\nAttacker's work: brute force 2^{est['brute_force_log2']:.1f} tries, "
          f"Prange ISD 2^{est['prange_iterations_log2']:.1f} rounds\n")


def cmd_levels(args):
    print("\nLEVELS")
    print(f"{'lvl':<4}{'name':<15}{'n':>6}{'t':>5}{'k':>6}  {'brute':>9}  {'prange':>9}  note")
    for lv, p in LEVELS.items():
        k = p["n"] - p["m"] * p["t"]
        est = estimate(p["n"], k, p["t"])
        print(f"{lv:<4}{p['name']:<15}{p['n']:>6}{p['t']:>5}{k:>6}  "
              f"2^{est['brute_force_log2']:>6.1f}  2^{est['prange_iterations_log2']:>6.1f}  {p['note']}")
    print("(k shown is the usual value; the real k can be slightly larger)\n")
    print("SCENARIOS")
    for s, d in SCENARIOS.items():
        print(f"  {s:<10} {d}")
    print()


def cmd_challenge(args):
    rng = random.Random(args.seed) if args.seed is not None else random.SystemRandom()
    if args.scenario == "oracle":
        sys.exit("The oracle scenario only runs live: use 'attack --level N --scenario oracle'.")
    pub, secret = build_challenge(args.level, args.scenario, rng)
    with open(args.out, "w") as f:
        json.dump(pub, f, indent=1)
    print(f"Wrote {args.out}: level {args.level}, scenario '{args.scenario}', "
          f"n={pub['params']['n']} k={pub['params']['k']} t={pub['params']['t']}")
    if args.save_secret:
        s = {k: v for k, v in secret.items() if k != "_sk"}
        sk = secret["_sk"]
        s.update({"goppa_polynomial": sk.g, "support": sk.support, "permutation": sk.perm})
        with open(args.save_secret, "w") as f:
            json.dump(s, f, indent=1)
        print(f"Wrote instructor answer file {args.save_secret} (do NOT share)")


def _live_or_file(args):
    if args.challenge:
        with open(args.challenge) as f:
            return json.load(f), None, args.challenge
    if args.level is None:
        sys.exit("give --challenge FILE or --level N")
    rng = random.Random(args.seed) if args.seed is not None else random.SystemRandom()
    pub, secret = build_challenge(args.level, args.scenario, rng)
    return pub, secret, "live"


def cmd_attack(args):
    pub, secret, source = _live_or_file(args)
    print(f"Running {args.attack} on {source} (level {pub['level']}, scenario '{pub['scenario']}', "
          f"n={pub['params']['n']} t={pub['params']['t']}), time limit {args.time_limit}s ...")
    res = run_attack(args.attack, pub, secret, args.time_limit, args.query_limit)
    status = "SUCCESS - message recovered!" if res["success"] else f"not solved ({res['outcome']})"
    print(f"\nResult: {status}")
    print(f"Time:   {res['seconds']:.2f}s")
    if pub["scenario"] == "oracle":
        print(f"Oracle queries: {res['oracle_queries']}")
    if res["error"]:
        print("\nDetails:\n" + str(res["error"]))
    if args.name:
        _record(args.results, {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "name": args.name,
                               "attack": os.path.basename(args.attack),
                               "source": os.path.basename(source),
                               "level": pub["level"], "scenario": pub["scenario"],
                               "success": res["success"], "seconds": round(res["seconds"], 3),
                               "oracle_queries": res["oracle_queries"]})
        print(f"Recorded in {args.results}")


def cmd_baseline(args):
    pub, _, source = _live_or_file(args)
    ch = Challenge(pub)
    fn = {"brute": brute_force, "prange": prange, "lee-brickell": lee_brickell}[args.method]
    print(f"Baseline '{args.method}' on {source} (n={ch.n} k={ch.k} t={ch.t}), max {args.time_limit}s ...")
    t0 = time.time()
    msg, work = fn(ch, args.time_limit)
    ok = msg is not None and check_answer(ch, msg)
    print(f"{'SUCCESS' if ok else 'not solved'} after {work} tries/rounds in {time.time()-t0:.2f}s")


def cmd_estimate(args):
    if args.level is not None:
        p = LEVELS[args.level]
        n, t = p["n"], p["t"]
        k = args.k or n - p["m"] * p["t"]
    else:
        if not (args.n and args.t):
            sys.exit("give --level or --n, --t (and optionally --k)")
        n, t = args.n, args.t
        k = args.k or n - math.ceil(math.log2(n)) * t
    est = estimate(n, k, t)
    print(f"\nn={n} k={k} t={t}")
    for name, v in est.items():
        print(f"  {name:<30} 2^{v:.1f}")
    # time one Prange round on a random code of this size
    rng = random.Random(1)
    G = [rng.getrandbits(n) for _ in range(k)]
    cols = list(range(n))
    t0, rounds = time.time(), 0
    while time.time() - t0 < 1.0:
        rng.shuffle(cols)
        rref(G, n, col_order=cols, track=True, max_pivots=k)
        rounds += 1
    per = (time.time() - t0) / rounds
    print(f"\n  One Prange round takes about {per*1000:.1f} ms here")
    print(f"  Expected Prange time on this machine: {_fmt_seconds(per * 2 ** est['prange_iterations_log2'])}")
    print(f"  Expected brute-force time (~1 microsecond/try): "
          f"{_fmt_seconds(1e-6 * 2 ** est['brute_force_log2'])}\n")


def cmd_selftest(args):
    rng = random.Random(12345)
    print("Self-test")
    for m in range(2, 13):
        GF(m)
    print("  GF(2^m) tables for m=2..12 ............ ok")
    for lv in range(0, args.max_level + 1):
        p = LEVELS[lv]
        t0 = time.time()
        public, sk = keygen(p["m"], p["n"], p["t"], rng)
        n, k, t = sk.n, sk.k, sk.t
        H = parity_check_from_generator(public, n)
        for _ in range(5):
            msg = rng.getrandbits(k)
            for w in range(0, t + 1):
                e = random_error(n, w, rng)
                c = vec_mat(msg, public) ^ e
                res = decrypt(sk, c)
                assert res is not None and res[0] == msg and res[1] == e, "decrypt failed"
            assert is_codeword(vec_mat(msg, public), H)
            for _ in range(3):  # t+1 errors must never give back the right message
                res = decrypt(sk, vec_mat(msg, public) ^ random_error(n, t + 1, rng))
                assert res is None or res[0] != msg, "t+1 errors decoded to the true message"
        for scen in ("standard", "resend", "weak-rng", "leaky"):
            pub, sec = build_challenge(lv, scen, rng)
            ch = Challenge(json.loads(json.dumps(pub)))
            assert check_answer(ch, str_to_bits(sec["message"]))
            assert normalise_answer({"error": sec["errors"][0]}, ch) == str_to_bits(sec["message"])
        print(f"  level {lv}: keygen+encrypt+decrypt+challenges ok "
              f"(n={n} k={k} t={t}, {time.time()-t0:.1f}s)")
    print("All tests passed.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="McEliece Lab: break a real McEliece cryptosystem.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="watch key generation, encryption and decryption")
    d.add_argument("--level", type=int, default=0, choices=LEVELS)
    d.add_argument("--seed", type=int, default=None)
    d.set_defaults(func=cmd_demo)

    sub.add_parser("levels", help="list levels and scenarios").set_defaults(func=cmd_levels)

    c = sub.add_parser("challenge", help="create a challenge file to hand out")
    c.add_argument("--level", type=int, required=True, choices=LEVELS)
    c.add_argument("--scenario", default="standard", choices=SCENARIOS)
    c.add_argument("--out", required=True)
    c.add_argument("--seed", type=int, default=None, help="reproducible challenge (instructor only)")
    c.add_argument("--save-secret", help="also write the answer to this file (instructor only)")
    c.set_defaults(func=cmd_challenge)

    for name, helptext, func in (("attack", "run YOUR attack file and score it", cmd_attack),
                                 ("baseline", "run a built-in attack", cmd_baseline)):
        a = sub.add_parser(name, help=helptext)
        g = a.add_mutually_exclusive_group()
        g.add_argument("--challenge", help="challenge JSON file")
        g.add_argument("--level", type=int, choices=LEVELS, help="generate a fresh live challenge")
        a.add_argument("--scenario", default="standard", choices=SCENARIOS)
        a.add_argument("--seed", type=int, default=None)
        a.add_argument("--time-limit", type=float, default=300 if name == "attack" else 60)
        if name == "attack":
            a.add_argument("--attack", required=True, help="your Python file with attack(ch)")
            a.add_argument("--name", help="your name for the leaderboard")
            a.add_argument("--results", default="results.csv")
            a.add_argument("--query-limit", type=int, default=None, help="oracle queries allowed (default 20*n)")
        else:
            a.add_argument("--method", default="prange", choices=["brute", "prange", "lee-brickell"])
        a.set_defaults(func=func)

    e = sub.add_parser("estimate", help="predict how hard a level or parameter set is")
    e.add_argument("--level", type=int, choices=LEVELS)
    e.add_argument("--n", type=int)
    e.add_argument("--k", type=int)
    e.add_argument("--t", type=int)
    e.set_defaults(func=cmd_estimate)

    s = sub.add_parser("selftest", help="check the lab works on this computer")
    s.add_argument("--max-level", type=int, default=3, choices=LEVELS)
    s.set_defaults(func=cmd_selftest)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
