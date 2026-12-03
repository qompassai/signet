#!/usr/bin/env python3
"""Independent Shamir implementation over GF(256)/0x11d (slow arithmetic only),
used to (a) produce known-answer share vectors for the crate harness and
(b) recover crate-dealt shares independently."""
import json

POLY = 0x11D

def mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= POLY & 0xFF
        b >>= 1
    return p

def inv(b):
    # brute-force inverse: independent of pow/log tables
    for c in range(1, 256):
        if mul(b, c) == 1:
            return c
    raise ValueError("no inverse")

def eval_poly(coeffs, x):
    # coeffs: highest degree first, constant (secret byte) last -- crate order
    acc = 0
    for c in coeffs:
        acc = mul(acc, x) ^ c
    return acc

def interpolate_at_0(shares):
    # shares: list of (x, [y bytes]); Lagrange at 0, per byte position
    n = len(shares[0][1])
    out = []
    for s in range(n):
        acc = 0
        for i, (xi, yi) in enumerate(shares):
            num, den = 1, 1
            for j, (xj, _) in enumerate(shares):
                if i == j:
                    continue
                num = mul(num, xj)
                den = mul(den, xj ^ xi)
            acc ^= mul(yi[s], mul(num, inv(den)))
        out.append(acc)
    return bytes(out)

# ---- Vector A: threshold 2, secret byte 0x53, coefficient a1 = 0xCA.
# f(z) = 0xCA*z + 0x53. Hand-checkable: f(1)=0xCA^0x53=0x99.
fA = [0xCA, 0x53]
sharesA = {x: eval_poly(fA, x) for x in (1, 2, 3, 4, 5)}
print("Vector A shares:", {x: hex(y) for x, y in sharesA.items()})
assert sharesA[1] == 0x99
assert interpolate_at_0([(1, [sharesA[1]]), (2, [sharesA[2]])]) == bytes([0x53])
assert interpolate_at_0([(3, [sharesA[3]]), (5, [sharesA[5]])]) == bytes([0x53])

# ---- Vector B: threshold 3, secret [0x01,0x02,0x03,0x04] (the crate doc example
# secret), fixed coefficients per byte (degree 2, highest first).
secretB = [0x01, 0x02, 0x03, 0x04]
coeffsB = [
    [0xA1, 0x42, 0x01],
    [0x07, 0xBE, 0x02],
    [0xFF, 0x10, 0x03],
    [0x5A, 0x5A, 0x04],
]
sharesB = {}
for x in range(1, 8):
    sharesB[x] = [eval_poly(coeffsB[b], x) for b in range(4)]
print("Vector B shares:", {x: [hex(v) for v in y] for x, y in sharesB.items()})
rec = interpolate_at_0([(2, sharesB[2]), (5, sharesB[5]), (7, sharesB[7])])
assert rec == bytes(secretB), rec
rec2 = interpolate_at_0([(1, sharesB[1]), (2, sharesB[2]), (3, sharesB[3]), (4, sharesB[4])])
assert rec2 == bytes(secretB)  # extra shares beyond threshold also recover

# ---- Vector C: threshold 2, 32-byte secret (CA-key-sized), fixed coefficients.
secretC = bytes(range(0x20, 0x40))
coeffsC = [[(0x37 + 11 * i) & 0xFF or 0x9E, secretC[i]] for i in range(32)]
sharesC = {x: [eval_poly(coeffsC[b], x) for b in range(32)] for x in (1, 2, 3)}
assert interpolate_at_0([(1, sharesC[1]), (3, sharesC[3])]) == secretC
print("Vector C shares computed (32-byte secret, t=2)")

# ---- Exhibit: coefficient range [1,255] excludes exactly one secret candidate
# per byte at t=2. Given one share (x=1, y), s = y ^ a1*1 for a1 in 1..=255.
y = 0x99
cands = {y ^ mul(a1, 1) for a1 in range(1, 256)}
print(f"t=2 exclusion exhibit: share (1, 0x99) leaves {len(cands)} of 256 candidate "
      f"secret bytes; excluded value = {0x99:#04x} (the share's own y)")

vectors = {
    "A": {"threshold": 2, "secret": [0x53],
          "shares": {str(x): [y] for x, y in sharesA.items()}},
    "B": {"threshold": 3, "secret": secretB, "shares": {str(x): y for x, y in sharesB.items()}},
    "C": {"threshold": 2, "secret": list(secretC),
          "shares": {str(x): y for x, y in sharesC.items()}},
}
json.dump(vectors, open("vectors.json", "w"), indent=1)
print("vectors.json written")
