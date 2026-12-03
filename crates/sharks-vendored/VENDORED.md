# Vendored `sharks` 0.5.0 — provenance and pins

This directory is a **vendored copy** of the `sharks` crate (Shamir's
Secret Sharing over GF(2⁸)), consumed by `signet-threshold` under
condition **C1** of the estate audit
(`~/workspace/signet-20261202/SHARKS-AUDIT.md`, verdict
ADOPT-WITH-CONDITIONS). Stock-crate dealing is never used anywhere in
the signet family.

## Provenance

- Upstream: `sharks` 0.5.0, `github.com/c0dearm/sharks`, MIT OR
  Apache-2.0 (licences carried in this directory).
- Upstream `.crate` sha256:
  `902b1e955f8a2e429fb1bad49f83fb952e6195d3c360ac547ff00fb826388753`
  (byte-identical to the crates.io index checksum; verified again at
  vendoring time against the audit's extraction).
- Upstream git sha (`.cargo_vcs_info.json`):
  `e7e23ba899c2a80d622f57f96c61e814325f8e20` — the repository HEAD;
  the published artefact is the release commit, no drift.

## The one-line fix (C1, cures RUSTSEC-2024-0398 / audit F1)

`src/math.rs`, in `random_polynomial` — the Cure53/blahaj correction:

```diff
-    let between = Uniform::new_inclusive(1, 255);
+    let between = Uniform::new_inclusive(0, 255);
```

That is the **only** change to upstream source. `diff -r` of the
vendored `src/` against the audited extraction shows exactly this one
line; `field.rs`, `lib.rs`, and `share.rs` are byte-identical to
upstream. (The comment above the changed line still reads "between
`[1, 255]`" — left untouched so the source diff stays exactly one
line; this note is the correction of record.) Recovery is untouched
by the fix and stays byte-compatible with stock-dealt shares.

## Packaging trims (not source changes)

- `Cargo.toml` rewritten in the upstream repo's shape minus: the
  `[[bench]]` target and `criterion` dev-dependency (benches not
  carried), and the `fuzzing` feature / `arbitrary` dependency. The
  `rand_chacha` 0.3 dev-dependency **is** carried: the crate's own
  unit tests deal from a seeded ChaCha (test code only) and need it
  to compile in-tree.
- `tests/f1_regression.rs` is an **addition** of this vendored copy
  (the RUSTSEC-2024-0398 regression test), not upstream code.
- This file replaces the upstream README as the package readme.

## Hash pins (post-fix, vendoring date 2026-12-02)

Per-file sha256 of `src/`:

```
fe9690b31c6bd644fc7731d56520dcc26004cf6e0a3477f81484bd1834988a29  src/field.rs
4bcdcc81b66648282116c7378fa95e4fe1b0b06f1ba3755f4b2969faffafb195  src/lib.rs
9002c0b6bad194cd67896804804617eae01d8879bae05df68378fef92aa3fab4  src/math.rs
1ddbf62a8d292f9e167378f4a0b6e54771c1f6fa740c368fb13b37e9e75c08ca  src/share.rs
```

Tree pin: sha256 of the four lines above (each `"<sha256>  src/<name>"`,
LF-terminated, in the order shown):

```
87ae0b1a17c86d7f1002fb0a90f4f93965ff646309def934a4b7347b1c6f8ccf
```

`signet-threshold` carries a pin test asserting this digest over the
vendored tree it was built against; a deliberate future change to the
vendored copy updates both pins in the same commit, with the audit
battery re-run (audit §5, C1).
