#!/usr/bin/env python3
"""Cross-direction check for the vendored-battery re-run: recover
crate-dealt shares (crate_dealt_shares.json, produced by a harness run)
with the independent slow-arithmetic Shamir implementation.

Usage: cross_recover.py <path-to-crate_dealt_shares.json>
Exits nonzero on any mismatch.
"""
import itertools
import json
import sys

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
    for c in range(1, 256):
        if mul(b, c) == 1:
            return c
    raise ValueError("no inverse")


def interpolate_at_0(shares):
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


def main() -> int:
    data = json.load(open(sys.argv[1]))
    secret = bytes(data["secret"])
    shares = [(s["x"], s["y"]) for s in data["shares"]]
    # The harness deals t=3 of 5: check three distinct 3-combinations.
    combos = [(0, 1, 2), (0, 3, 4), (1, 2, 4)]
    ok = 0
    for combo in combos:
        picked = [shares[i] for i in combo]
        recovered = interpolate_at_0(picked)
        good = recovered == secret
        print(f"cross-recover combo {combo}: {'OK' if good else 'MISMATCH'}")
        ok += good
    print(f"cross-recovery: {ok}/3 combinations")
    return 0 if ok == 3 else 1


if __name__ == "__main__":
    sys.exit(main())
