# `sharks` Audit — Signet Phase 1, Tranche-2 Precondition

- **Commission:** audit-first precondition for Signet Phase 1 tranche 2
  (determination §7 D-item 4; tranche-1 record gate table: "`sharks`
  threshold integration — NOT RUN, by commission"). Audit only; no
  integration; the signet workspace was not modified.
- **Subject:** `sharks` **0.5.0** (crates.io), the Shamir secret-sharing
  crate the determination §4.7 names for key-group threshold splitting
  (§4.3), to be used for threshold CA custody (2-of-3).
- **Pin evidence:** `.crate` sha256
  `902b1e955f8a2e429fb1bad49f83fb952e6195d3c360ac547ff00fb826388753`,
  byte-identical to the crates.io index checksum. Repository
  `github.com/c0dearm/sharks`; the crate's `.cargo_vcs_info.json` git
  sha `e7e23ba899c2a80d622f57f96c61e814325f8e20` is the repository's
  current HEAD — the published artefact is the repo HEAD, no drift.
  Licence MIT/Apache-2.0.
- **Method:** full source read (all 636 lines: `lib.rs` 218, `field.rs`
  228, `math.rs` 98, `share.rs` 92); field arithmetic verified
  exhaustively against an independent shift-and-reduce implementation;
  known-answer vectors computed by an independent Python Shamir
  implementation and driven through the crate in both directions;
  adversarial battery executed against the crate's public API. Audit
  workspace: `~/workspace/signet-20261202/sharks-audit/` (harness,
  scripts, vectors — kept as evidence; nothing written to the signet
  tree).

## Verdict

**ADOPT-WITH-CONDITIONS.** The core mathematics is correct — verified
exhaustively, not sampled — and reconstruction (`recover`) is sound on
every path the integrated system will exercise once the boundary
conditions below are enforced. But the stock crate must not be used
as-is: its dealing path carries a published, unpatched RustSec
advisory (F1), and its public API silently accepts three inputs that
corrupt or dictate reconstruction (F2–F4). All of these are curable at
signet's layer plus one one-line correction to the dealing code; the
conditions in §5 are integration requirements for tranche 2, not
suggestions. If the Owner prefers an upstream dependency to a vendored
copy, the named alternative is `blahaj` (the maintained fork created
to carry the F1 fix) — it would need this same audit battery before
adoption; it was not audited here.

## 1. What the crate is

Byte-wise Shamir secret sharing over GF(2⁸): one polynomial per secret
byte, shares are `(x, y)` with `x ∈ 1..=255`, share serialisation is
`[x ‖ y…]` (secret length + 1 bytes; no version, threshold, or
dealing identifier in the format). Dependencies (resolved today):
`rand` 0.8.8, `hashbrown` 0.9.1 (+`ahash` 0.4.8), `zeroize` 1.9.2
(optional, default-on). **No `unsafe` code anywhere in the crate.**
`Share` and `GF256` zeroize on drop under the default
`zeroize_memory` feature. `no_std` capable. API surface is three
methods: `dealer`, `dealer_rng`, `recover`.

## 2. Cryptographic verification (all PASS)

- **Field.** GF(2⁸) modulo `0x11d` (x⁸+x⁴+x³+x²+1, the AES
  polynomial). Independently confirmed irreducible over GF(2) by trial
  division against every polynomial of degree ≤ 4, and 2 is a
  generator: multiplicative order exactly 255, so the log/exp table
  construction is valid.
- **Tables.** `LOG_TABLE` (256 entries) and `EXP_TABLE` (512 entries,
  the 255-period doubled to absorb log sums) regenerated from
  shift-and-reduce arithmetic match the crate's tables **byte for
  byte**. Exhaustive check: table mul/div vs independent arithmetic
  over all 256×255 operand pairs (divisor ≠ 0) — **0 mismatches**.
- **Interpolation.** `interpolate` is Lagrange at x = 0; in
  characteristic 2 the coded form `x_j / (x_j − x_i)` is exactly the
  standard basis `∏ x_j/(x_i − x_j)` (negation is identity, subtraction
  is XOR). Verified behaviourally by the vectors below.
- **Known-answer tests (independent vectors → crate).** A Python
  Shamir implementation using only shift-and-reduce multiplication
  and brute-force inversion produced fixed-coefficient vectors:
  A (t=2, 1-byte secret, shares at x = 1,2 / 3,5 / 1,2,4), B (t=3,
  4-byte secret, shares 2,5,7 and 1,2,3,4), C (t=2, 32-byte secret —
  CA-key-sized — shares 1,3). Crate `recover` reproduced the secret
  in **6/6** cases.
- **Cross-direction.** Shares dealt by the crate (`dealer`,
  thread_rng, t=3-of-5, 32-byte secret) were recovered by the
  independent Python implementation in 3/3 share combinations —
  crate dealing and independent recovery agree.
- **Crate's own suite:** 14 unit + 7 doc tests, all pass (run from a
  scratch copy; the audited extraction was not modified).
- **Randomness.** `dealer()` uses `rand::thread_rng()` — rand 0.8's
  ChaCha12 CSPRNG seeded from the OS via `getrandom`. Coefficient
  sampling uses `rand`'s `Uniform` (rejection sampling, no modulo
  bias). Dealer evaluation starts at x = 1 — an x = 0 share, which
  would be the secret itself, is never dealt.
- **Dealer honesty.** Plain Shamir: the dealer knows the secret and
  nothing binds it to a single polynomial (no VSS commitments). In
  signet's design the dealer is the Owner's own ceremony machinery
  splitting the Owner's own key, so dealer honesty is self-honesty
  and this is acceptable; if shares were ever dealt by a less-trusted
  party, a verifiable scheme would be a new determination.

## 3. Findings

### F1 — HIGH. Coefficient bias in dealing (RUSTSEC-2024-0398, unpatched)

`math::random_polynomial` samples every non-constant coefficient from
`Uniform::new_inclusive(1, 255)` — zero is excluded. Shamir's scheme
requires coefficients uniform over the whole field. Consequences,
quantified independently in this audit and matching the published
advisory (Cure53, 2024-11-16; `patched = []` — no fixed `sharks`
release exists; the maintainer could not be reached and the fix was
published as the `blahaj` fork):

- *Single dealing:* given t−1 shares, exactly the candidate secret
  bytes whose interpolating polynomial would need a zero coefficient
  are excluded. At t=2 this is exactly **one excluded byte value per
  byte position per share set** (demonstrated numerically in the
  audit workspace: a share (1, 0x99) leaves 255 of 256 candidates,
  excluding precisely its own y). Entropy loss ≈ log2(256/255) ≈
  0.0056 bits/byte — negligible for a single dealing of a 256-bit key.
- *Repeated dealing of the same secret:* exclusions from independent
  dealings intersect and compound; Cure53 estimates a 2-of-N secret
  dealt 500–1500 times becomes brute-forceable. This is the real
  attack, and it is a *usage-pattern* property.
- `recover` is unaffected; already-dealt shares recombine correctly.

Signet's exposure under its design: threshold splitting is reserved
for the CA backup / highest-value secrets (§4.3), dealt at key
generation in an Owner-present ceremony — once per secret in the
intended lifecycle. That keeps the compounding attack out of reach,
but the estate should not carry a known-biased primitive when the
correction is one line (lower bound `1` → `0`, exactly the
Cure53/blahaj fix). Hence condition C1/C2.

### F2 — HIGH at the API boundary. A share with x = 0 dictates reconstruction

`Share::try_from` accepts x = 0 (the dealer never emits one).
Demonstrated against the crate: `recover` of {(0, 0xEE), (1, genuine)}
at t=2 returns `Ok(0xEE)` — the forged share's y *is* the output.
Mechanism: the x=0 share's Lagrange factors are all `x_j/(x_j − 0) =
1`, so its term is its own y; every other share's term gains the
factor `0/(0 − x_i) = 0` and vanishes. Whoever can substitute one
share with x = 0 chooses the reconstructed secret outright, provided
one genuine share is present. In the integrated system this is
reachable only if unauthenticated shares reach `recover` — which
condition C5 (shares exist only inside AEAD-wrapped stanzas) and C4
(reject x = 0 before recovery) close.

### F3 — MEDIUM. Duplicate shares silently corrupt reconstruction

`recover` counts *distinct* x values for its threshold check but
passes **all** shares, duplicates included, to `interpolate`.
Demonstrated: shares (1, 2, 2) at t=2 return `Ok(0xb4)` for a secret
of `0x53` — a wrong key with no error. (The crate's own duplicate
test covers only the case where duplication drops the distinct count
below threshold, which does error.) In a custody ceremony, a
duplicated share file — operator error or substitution — would
surface only as a downstream unwrap failure. Condition C4 (dedupe /
reject duplicate x before recovery) closes it.

### F4 — MEDIUM. Thresholds 0 and 1 are constructible; every share is the secret

`Sharks(pub u8)` has no validation. Demonstrated: under `Sharks(0)`
and `Sharks(1)` the dealt shares' y bytes **are** the secret bytes,
and `Sharks(0).recover` of a single share returns the secret. This is
the mathematically consistent degenerate case, but nothing stops a
misconfigured caller from splitting a CA key into plaintext copies.
Condition C3 (signet refuses threshold < 2 at its own layer) closes
it.

### F5 — LOW, by design. Shares are unauthenticated (malleability, mixed dealings)

Plain Shamir authenticates nothing, and the crate is faithful to
that: one flipped bit in a share → `Ok` with a wrong secret
(demonstrated: `0x53` → `0xa6`); shares from two different dealings
of the same length mix to `Ok` garbage equal to neither secret
(demonstrated). The share format carries no dealing identifier, so
binding shares to a dealing is entirely the caller's job. What this
means for signet's custody design, against what the determination
already says: §4.3 wraps **each group's share to that group's
recipients** as a stanza of the envelope file, and the file header is
HMAC-authenticated — so in the integrated system a substituted or
bit-flipped share fails AEAD unwrap *before* it can reach `recover`,
and a reconstructed key is only ever trusted by using it to unwrap
(condition C5 makes that verification step explicit and mandatory).
With C4+C5 in force, F5 is the expected Shamir property, fully
compensated. Without them it would be a finding against the
integration, not the crate.

### F6 — INFO. Division by zero is silently wrong, but unreachable

`GF256::div` computes x/0 = x (the log table's index-0 filler is 0).
It is not reachable through the public API: interpolation only ever
divides by `x_j − x_i` for `x_j ≠ x_i`, and `GF256` is crate-private.
No action.

### F7 — INFO. Not constant-time

Field arithmetic is table lookup indexed by secret-dependent values,
with data-dependent zero branches. A cache-timing observer co-resident
with the reconstruction process is the theoretical adversary. Signet's
threat model (determination T1–T3) has reconstruction happening in an
offline ceremony or a local-socket daemon on the Owner's machine, not
in a remotely reachable or multi-tenant path; acceptable as designed,
and tranche 2 must keep it that way (no network-facing reconstruction
endpoint).

### F8 — INFO. Documentation and edge nits

Docs claim "maximum number of shares … 256"; the evaluator yields
exactly 255 (x = 1..=255) — demonstrated. Dealing an empty secret
produces empty-y shares that cannot round-trip through
`Share::try_from` (minimum 2 bytes); signet splits fixed-length keys,
and C3's layer should refuse empty input anyway. Share length reveals
secret length — inherent to byte-wise Shamir, a non-issue for
fixed-size keys. Error paths that should refuse do: below-threshold,
empty set, and mismatched share lengths all return `Err`
(demonstrated); no panic was reachable through the public API in the
battery (the historical panics were fixed in 0.4.1 per the changelog).

## 4. Maintenance posture and dependency surface

- **Unmaintained.** Latest release 0.5.0, 2021-03-14; repository HEAD
  is that release commit — no code change in over five years. Single
  maintainer (Aitor Ruano); the RUSTSEC-2024-0398 advisory records
  that attempts to reach the maintainer were unsuccessful. The
  maintainer's own issue #5, "Perform a security audit to this
  library" (2020-01-22), is still open — this audit is the first full
  one on record. Issue #20 (2023-10-23, unanswered): the `ahash`
  yank, below.
- **Usage in the wild:** ~233k all-time downloads (160k for 0.5.0),
  11 reverse dependencies on crates.io, 68 GitHub stars. Modest but
  real deployment; the crate is small enough that its risk is
  dominated by F1, not by obscurity.
- **Advisories (RustSec/OSV, checked 2026-12-02):**
  - `sharks` 0.5.0 — **RUSTSEC-2024-0398** (F1). No other advisories.
  - `rand` — RUSTSEC-2026-0097 (informational unsoundness in
    `thread_rng` under a custom-logger re-entrancy) is **patched in
    0.8.6+**; the resolved 0.8.8 is clean. (0.8.5 and earlier are
    affected; pinning matters — C6.)
  - `hashbrown` 0.9.1 — the crate's only advisory, RUSTSEC-2024-0402,
    affects exactly =0.15.0's borsh feature; 0.9.1 is in the
    explicitly unaffected range.
  - `rand_core` 0.6.4, `rand_chacha` 0.3.1, `getrandom` 0.2.17,
    `ahash` 0.4.8, `zeroize` 1.9.2 — no advisories.
- **The ahash yank (build fragility, not a vulnerability).**
  `hashbrown` 0.9.1 pulls `ahash` 0.4; versions 0.4.2–0.4.7 are
  yanked. Fresh resolution today picks 0.4.8 and builds — proven by
  this audit's harness — but the margin is one yank wide. A committed
  `Cargo.lock` (already the determination's pinning discipline) makes
  yanks non-fatal, since locked versions remain downloadable. C7.

## 5. Conditions for tranche 2 (integration requirements)

- **C1 — Vendored one-line fix for F1.** Consume `sharks` 0.5.0 as a
  vendored copy (or `[patch]` equivalent) with exactly one change:
  in `math::random_polynomial`, `Uniform::new_inclusive(1, 255)` →
  `Uniform::new_inclusive(0, 255)` — the Cure53/blahaj correction for
  RUSTSEC-2024-0398. Stock-crate dealing is not used. The vendored
  copy's diff is recorded in the tranche-2 record, its hash pinned,
  and this audit's full battery (field tables, KATs both directions,
  adversarial set) re-run against it before first use. Recovery is
  untouched by the fix and stays byte-compatible with stock-dealt
  shares. (Alternative, if the Owner rules against vendoring:
  evaluate `blahaj` under the same battery.)
- **C2 — One dealing per secret.** A secret is Shamir-dealt exactly
  once, at key generation. Re-dealing the same secret is prohibited;
  replacement is a rotation to a new secret. This keeps F1's
  compounding attack (≥ ~500 dealings) unreachable by construction,
  independent of C1.
- **C3 — Threshold and input validation at signet's layer.** Refuse
  threshold < 2, threshold > group count, and empty secrets before
  calling the crate (closes F4, F8).
- **C4 — Pre-recovery share hygiene in signetd.** Before `recover`:
  reject any share with x = 0, reject duplicate x values, require the
  expected share length and ≥ threshold distinct x (closes F2, F3).
- **C5 — Shares only inside authenticated envelopes; reconstruction
  verified by use.** Shares travel and rest only as AEAD-wrapped
  stanzas per determination §4.3; the reconstructed key is trusted
  only after it successfully verifies/unwraps (header MAC / AEAD
  tag). Reconstruction output is never consumed unverified (closes
  F5 in the integrated system).
- **C6 — CSPRNG only.** Deal via `dealer()` (`thread_rng`) or
  `dealer_rng` with an OS-backed CSPRNG — never a seeded PRNG
  outside tests (the crate's own doc example deals from a fixed-seed
  ChaCha; that pattern must not be copied). Pin `rand` ≥ 0.8.6.
- **C7 — Lockfile pinning.** The full dependency set is pinned in
  `Cargo.lock` per the determination's existing discipline, `ahash`
  0.4.8 / `hashbrown` 0.9.1 named explicitly (the yank margin, §4).
- **C8 — Zeroize the reconstruction.** Wrap the returned secret in
  `Zeroizing` at the signet layer (the crate zeroizes shares on drop;
  the recovered `Vec<u8>` is plain).

## 6. Gates (verifier clause)

| Gate | State | Evidence |
|---|---|---|
| GF(256) tables vs independent construction (byte-exact; exhaustive mul/div, 0 mismatches) | TRIPPED | `verify_gf.py` output, audit workspace |
| Irreducibility of 0x11d; generator order of 2 = 255 | TRIPPED | `verify_gf.py` |
| Independent KATs → crate recover (6/6, incl. 32-byte t=2) | TRIPPED | harness `[PASS]` lines |
| Crate-dealt shares → independent recovery (3/3 combinations) | TRIPPED | `independent_shamir.py` on `crate_dealt_shares.json` |
| Crate's own suite (14 unit + 7 doc) | TRIPPED | `cargo test --release`, scratch copy |
| Adversarial battery: duplicates, x=0, t∈{0,1}, mixed dealings, bit-flip, error paths, share ceiling | TRIPPED | harness `[ADV]` lines — F2/F3/F4/F5 behaviours demonstrated, not inferred |
| Advisory sweep over crate + full resolved dependency set | TRIPPED | OSV/RustSec, §4 |
| `blahaj` as alternative | NOT RUN | Named only; needs the same battery if the Owner prefers it over C1's vendored fix |
| Vendored-fix re-verification (C1) | NOT RUN | Tranche-2 opening act, gated on this audit's verdict |

*End of audit.*
