#!/usr/bin/env python3
"""Independent verification of sharks 0.5.0 GF(256) tables + Shamir vectors.

GF arithmetic here is shift-and-reduce (Russian peasant) modulo a chosen
polynomial -- deliberately NOT log/exp tables, so the crate's tables are
checked against an independent construction.
"""
import re, sys

POLY = 0x11D  # x^8 + x^4 + x^3 + x^2 + 1

def gf_mul_slow(a, b, poly=POLY):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return p

def gf_pow(a, n, poly=POLY):
    r = 1
    while n:
        if n & 1:
            r = gf_mul_slow(r, a, poly)
        a = gf_mul_slow(a, a, poly)
        n >>= 1
    return r

# --- 1. Is 0x11d irreducible over GF(2)? A degree-8 poly is irreducible iff
# it has no factor of degree <= 4. Trial-divide by all polys of degree 1..4.
def poly_deg(p):
    return p.bit_length() - 1

def poly_mod(a, m):
    dm = poly_deg(m)
    while poly_deg(a) >= dm and a:
        a ^= m << (poly_deg(a) - dm)
    return a

def is_irreducible(p):
    d = poly_deg(p)
    for deg in range(1, d // 2 + 1):
        for f in range(1 << deg, 1 << (deg + 1)):
            if poly_deg(f) == deg and poly_mod(p, f) == 0:
                return False, f
    return True, None

irr, fac = is_irreducible(POLY)
print(f"0x11d irreducible over GF(2): {irr}" + ("" if irr else f" (factor {fac:#x})"))

# --- 2. Order of generator 2: must be 255 for the tables to be a valid log/exp pair.
ord2 = None
v = 1
for i in range(1, 300):
    v = gf_mul_slow(v, 2)
    if v == 1:
        ord2 = i
        break
print(f"multiplicative order of 2 mod 0x11d: {ord2}")

# --- 3. Regenerate LOG/EXP tables from slow arithmetic and diff vs the crate source.
exp = []
v = 1
for _ in range(255):
    exp.append(v)
    v = gf_mul_slow(v, 2)
log = [0] * 256
for i, val in enumerate(exp):
    log[val] = i
exp512 = [exp[i % 255] for i in range(512)]

src = open(sys.argv[1]).read()
def extract(name, src):
    m = re.search(name + r": \[u8; \d+\] = \[(.*?)\];", src, re.S)
    return [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", m.group(1))]

crate_log = extract("LOG_TABLE", src)
crate_exp = extract("EXP_TABLE", src)
print(f"LOG_TABLE match (256 entries): {crate_log == log}")
print(f"EXP_TABLE match (512 entries, doubled period): {crate_exp == exp512}")
print(f"LOG[0] in crate (undefined mathematically, table filler): {crate_log[0]:#x}")

# --- 4. Exhaustive mul/div check of table arithmetic vs slow arithmetic.
def tmul(a, b):
    if a == 0 or b == 0:
        return 0
    return crate_exp[crate_log[a] + crate_log[b]]

def tdiv(a, b):
    if a == 0:
        return 0
    return crate_exp[crate_log[a] + 255 - crate_log[b]]

bad = 0
for a in range(256):
    for b in range(1, 256):
        if tmul(a, b) != gf_mul_slow(a, b):
            bad += 1
        if tdiv(a, b) != gf_mul_slow(a, gf_pow(b, 254)):  # b^254 = b^-1
            bad += 1
print(f"exhaustive mul/div mismatches vs slow arithmetic (b != 0): {bad}")
print(f"division by zero in crate semantics: x/0 -> EXP[log(x)+255-LOG[0]] = x (silently); LOG[0]=0 filler")
print(f"  check: tdiv(0x53, 0) via crate formula = {crate_exp[crate_log[0x53] + 255 - crate_log[0]]:#04x} (input was 0x53)")
