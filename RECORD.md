# Signet Phase 1 — Tranche 1 Record

- **Commission:** Owner tap, 2026-12-02 13:44 PT (adopt determination,
  commission Phase 1); name `signet` ruled 13:42 PT, superseding the
  determination's working name `ward`.
- **Spec of record:** `~/workspace/pq-tooling-determination-20261202/DETERMINATION.md`.
  Clean-room boundary (§0) held: formats/protocol designed from the
  published specs and papers the determination cites; no reference-tool
  source consulted; byte-compat with age/SOPS is a non-goal. No
  hand-rolled primitives anywhere in the tree — every primitive is an
  audited RustCrypto crate pinned in `Cargo.lock`.
- **Build location:** local VM (this sandbox), not primo. Toolchain:
  `nightly-2026-10-30` (pinned in `rust-toolchain.toml`). sccache on
  this VM is broken (Redis backend refuses connections), so all cargo
  invocations ran with `RUSTC_WRAPPER=`; that is an environment defect,
  not a tree property.
- **Resolved primitive versions (Cargo.lock):** ml-kem 0.3.4,
  chacha20poly1305 0.10.1, x25519-dalek 2.0.1, ed25519-dalek 2.2.0,
  hkdf 0.12.4, hmac 0.12.1, sha2 0.10.9, scrypt 0.11.0.

## What landed, per crate

- **signet-format** — framing and vocabulary for the family: magics
  `signetfile/1`, `signetcert/1`, `signetatt/1`, `signetca/1`; strict
  field framing (tag u8 + length u32 LE; duplicates, truncation, and
  trailing bytes refused); bounded inputs (64 MiB input, 64 KiB field,
  32 fields, 256 B text); `Suite` (W1 = 0x01; byte 0x00 refuses as
  `suite_refused`, unknown bytes as `suite_unknown` — no fallback, ever);
  the closed snake-case `RefusalCode` vocabulary every crate refuses in.
- **signet-kem** — suite W1 recipient wrap: ephemeral X25519 DH +
  ML-KEM-768 encapsulation; combiner HKDF-SHA-256 (no salt) over
  `ss_x25519 ‖ ss_mlkem` with `info` = the full transcript (suite byte,
  recipient X25519 public, recipient ML-KEM EK, ephemeral public,
  ML-KEM ciphertext), so tampering with any stanza field destroys the
  wrap key. Wrap key seals the 32-byte file key under
  ChaCha20-Poly1305. Recipient keys are storable/restorable (X25519
  secret + 64-byte ML-KEM seed).
- **signet-file** — `signetfile/1` envelope: random file key, one
  stanza per recipient (≤32), header (recipient set included)
  authenticated by HMAC-SHA-256 keyed from the file key, payload as a
  STREAM construction (64 KiB ChaCha20-Poly1305 chunks, counter nonce,
  last-chunk flag). Open trial-unwraps stanzas, verifies the header MAC
  before decrypting a single payload byte. In-memory API this tranche;
  the chunk format is already the streaming format.
- **signet-cert** — offline CA + principal certs: CA key wrapped at
  rest under a passphrase (scrypt log_n 15 / r 8 / p 1, parameters
  stored in the `signetca/1` blob; ChaCha20-Poly1305 seal). `signetcert/1`
  issuance/verification: Ed25519 CA signature over the canonical
  encoding, key-id = first 16 bytes of SHA-256 of the holder public
  key, lifetime hard-capped at 24 h (default 4 h), `authorize()` checks
  window → principal → act class, each refusal named.
- **signet-policy** — the APPA-style pure `decide()` with the Phase-1
  bloch lane-wall policy: content labels join monotonically
  (`sfw` < `nsfw` < `nsfw-pure`); restricted content targeting a
  general repository denies as `lane_wall_refusal` with the remedy
  triple (`Sanitize`, `Isolate`). Deterministic; reads no clock, no
  environment, no state.
- **signet-attest** — `signetatt/1`: holder-signed binding of content
  SHA-256 (computed by `sign`, never caller-supplied) + context string
  + cert key-id + validity window + `decide()` verdict id. Verify
  checks signature → hash → context → window, each refusal named
  (`attestation_hash_mismatch`, `attestation_context_mismatch`,
  `attestation_expired`, …).
- **signetd** — SCAFFOLD ONLY: the `DaemonRequest`/`DaemonResponse`
  contract types (sign-attestation, unwrap-stanza) and a binary that
  refuses every request with `daemon_not_implemented`. The socket
  server, peer-credential enforcement, and holder-key custody are
  tranche 2. The scaffold exists so consumers can code against the
  contract and so a premature invocation fails loudly instead of
  falling back to ambient identity.

## Test evidence (mechanical counts, this run)

`cargo test --workspace`: **60 passed / 0 failed** — signet-attest 5,
signet-cert 12, signet-file 13, signet-format 11, signet-kem 11,
signet-policy 7, signetd 1. `cargo clippy --workspace --all-targets
-- -D warnings`: clean. `cargo fmt --all`: applied.

Known-answer vectors, all copied from the published RFC texts (never
from memory — see the correction note under Gates): HKDF RFC 5869
Test Case 1; X25519 RFC 7748 §6.1; Ed25519 RFC 8032 §7.1 TEST 1;
ChaCha20-Poly1305 RFC 8439 §A.5.

## Gates (verifier clause: every claim ships its positive control)

| Gate | State | Evidence |
|---|---|---|
| W1 wrap/unwrap round-trip; wrong recipient, tampered ML-KEM ct, tampered wrapped key → `unwrap_failed` | TRIPPED | signet-kem tests, 11/11 |
| Downgrade refusal: suite 0x00 → `suite_refused`, 0x7f → `suite_unknown`, no fallback | TRIPPED | signet-kem + signet-format tests |
| File seal/open round-trips (empty, small, multi-chunk, exact boundary, either-of-two recipients); non-recipient → `stanza_not_found` | TRIPPED | signet-file tests, 13/13 |
| Header tamper → `header_mac_mismatch`; payload tamper → `payload_tag_mismatch`; truncated/swapped/extended payload refused | TRIPPED | signet-file tests |
| CA wrap round-trip; wrong passphrase → `ca_unwrap_failed`; tampered CA blob → `ca_unwrap_failed` | TRIPPED | signet-cert tests |
| `bloch-promoter` 4 h cert authorises `promote`; expired → `cert_expired`; early → `cert_not_yet_valid`; wrong principal → `cert_wrong_principal`; wrong class → `cert_act_class_denied`; >24 h issuance → `cert_lifetime_exceeds_cap`; tampered cert / foreign CA → `cert_signature_invalid` | TRIPPED | signet-cert tests, 12/12 |
| Attestation propose→promote miniature verifies; substituted bytes → `attestation_hash_mismatch`; context replay → `attestation_context_mismatch`; expired → `attestation_expired`; tampered → `attestation_signature_invalid` | TRIPPED | signet-attest tests, 5/5 |
| Lane wall: nsfw/nsfw-pure → general denied by name with remedies; monotone join; determinism | TRIPPED | signet-policy tests, 7/7 |
| RFC KATs (HKDF 5869, X25519 7748, Ed25519 8032, ChaCha20-Poly1305 8439) | TRIPPED | in the kem/cert/file suites above |
| ML-KEM FIPS 203 full ACVP known-answer vectors | ~~HELD-UNTESTED~~ **DISCHARGED 2026-12-20** | Only seed-determinism + encapsulate/decapsulate self-consistency ran; no ACVP vector file was sourced this tranche. The self-consistency control does not substitute for ACVP. **Struck 2026-12-20 (Rule 13): the ACVP vector files were sourced from the primary NIST source and the KAT gate passes 240/240 — see the ACVP discharge addendum at the end of this record.** |
| ML-DSA (suite W2) | NOT RUN | W1 signs with Ed25519 per the determination; ml-dsa evaluation is Phase 2 and the crate is not yet a dependency. |
| signetd socket server / key custody | NOT RUN | Scaffold refuses by name; tranche 2. |
| `sharks` threshold integration | NOT RUN — by commission | Audit-first is the precondition (determination §7); it is the next tranche's opening act, not this one's omission. |
| bloch modification | NOT RUN — by commission | Design note below only; bloch untouched. |

**Correction of record (verifier clause working as intended):** the
first X25519 KAT in signet-kem was written from memory and FAILED
against the crate — the control caught it before anything landed on
it. The vectors in the tree now are copied verbatim from the RFC 7748
text fetched during this tranche, and the same fetch-from-source rule
was applied to the RFC 8032 vectors before they were written. Any
future KAT enters this tree from a fetched primary source or not at
all.

## Bloch integration design note (design only — bloch NOT modified)

What exists today (bloch main `ce0e1cd2`, record
`~/workspace/bloch-promote-hardening-20261202/RECORD.md`): propose
(`tool_memory_propose`) stamps `<!-- bloch:content_sha256 <hex> -->`
after the candidate's frontmatter and returns the hash; promote
(`memory_promote`) runs birth-metadata and lane-wall gates, verifies
the binding (`proposal_hash_mismatch` / `proposal_hash_missing`,
fail-closed), moves the file, and appends an attestation comment
`promoter:<role> git_identity:<name <email>> os_user:<user>`. The
hardening record states the gap plainly: the MCP stdio context
carries no authenticated principal, so identity is bound to the
repo's git identity and the server process's OS user — the strongest
*derived* sources, neither caller-supplied, but neither is a
cryptographic principal. Signet replaces exactly those two fields.

The integration, step by step, against the landed surfaces:

1. **Propose — unchanged.** The hash stamp and `content_sha256`
   result stay byte-for-byte as landed. Signet adds nothing at
   propose time; the binding it needs (content hash) already exists.
2. **Promote — pre-gates unchanged, then cert verification.** After
   the existing birth-metadata gate, the lane-wall gate (which can
   now call `signet_policy::decide` — the same vocabulary bloch
   already embodies, as shared tested code), and the existing hash
   verification, `memory_promote` additionally requires a presented
   `signetcert/1` (new promote input, e.g. `principal_cert`). The
   server holds the pinned CA public key in configuration.
   `Cert::parse_and_verify` then `cert.authorize(now, "bloch-promoter",
   "promote")`. Refusals surface by name — `cert_signature_invalid`,
   `cert_expired`, `cert_not_yet_valid`, `cert_wrong_principal`,
   `cert_act_class_denied`. No cert presented → fail closed with a
   bloch-side refusal in the existing style (proposed name:
   `principal_cert_missing`, mirroring `proposal_hash_missing`).
   The existing `pax|owner` role gate stays as a coarse pre-gate;
   the caller-supplied promoter string is demoted to a display hint
   and is never again evidence.
3. **Attestation — via signetd, never in-process.** The server sends
   `DaemonRequest::SignAttestation { cert, transcript }` over
   signetd's local socket, where the transcript binds: the verified
   candidate bytes (exactly the marker-stripped bytes the existing
   `content_sha256` covers), context `bloch-promote:<candidate-id>`,
   and the lane-wall `decide()` verdict id. signetd — the only
   component holding the unwrapped holder key — checks the cert and
   the transcript structure and returns the `signetatt/1`. The MCP
   server process never holds key material; that separation is the
   point of the daemon (§4.3).
4. **Verify before the move.** bloch verifies the returned
   attestation itself (`Attestation::verify` against the cert, the
   candidate bytes, the context, and now) before moving anything:
   `attestation_hash_mismatch` catches any substitution between
   daemon and move, `attestation_context_mismatch` binds the act to
   this candidate, the window bounds replay. Only then does the
   move happen — preserving the landed verify-before-move ordering.
5. **Attestation record — same home, cryptographic identity.** The
   appended comment keeps `sha256:<verified>
   proposed_sha256:<propose-time> hash_verified:true` and replaces
   `promoter:<role> git_identity:<…> os_user:<…>` with
   `principal:bloch-promoter cert_key_id:<hex>
   attestation_sha256:<hex>`, with the full `signetatt/1` bytes
   stored alongside in the memory repo so the record stays
   self-contained and offline-verifiable, as today's in-file
   attestation is. The git-identity/OS-user derivation code and its
   "no authenticated principal" comment are deleted in the same
   bloch change that lands this — no dual-identity period.
6. **No fallback.** If cert verification or the attestation fails
   for any reason, promote refuses; it never falls back to the
   git-identity binding. A fallback would silently re-open the gap
   the phase exists to close.
7. **Ceremony.** The 4-hour cert lifetime means promotion authority
   is minted in short windows from the offline, passphrase-wrapped
   CA (Owner-present act). Renewal is a re-issuance, not a config
   edit; expiry mid-queue refuses by name and is recoverable by
   re-minting, which is the intended friction.
8. **Sequencing.** This lands as a bloch lane AFTER signetd tranche
   2 (socket + custody) exists — until then bloch keeps the landed
   `ce0e1cd2` behaviour unchanged. The bloch lane's test additions
   mirror signet-cert's adversarial set at the promote surface
   (expired cert, wrong principal, substituted candidate), beside
   bloch's existing planted-tamper cases.

## Remainders (named, not silently dropped)

- signetd tranche 2: socket server, peer credentials, holder-key
  custody, transcript-structure enforcement, act logging.
- `sharks` audit, then threshold CA custody (2-of-3) — the next
  tranche's precondition and first act.
- Full label algebra in signet-policy (Phase 2); structured mode;
  ML-DSA / suite W2 evaluation; FIPS 203 ACVP vector file sourced
  and run; disk-streaming seal/open API in signet-file; the
  determination's Phase-2 file migration (age/SOPS estate files).
- The `signet-file` / `signet-policy` / `signet-attest` workspace
  path-deps are added to the root manifest by their first consumer
  (signetd, tranche 2) to keep the workspace warning-free.

---

# Tranche 2 — signetd server, key custody, Shamir key groups

Landed 2026-12-02 (evening) under the sharks audit's conditions
(`SHARKS-AUDIT.md`, verdict ADOPT-WITH-CONDITIONS). Local git only;
no remote exists and none was created; no pushes.

## What landed

1. **Vendored sharks 0.5.0** at `crates/sharks-vendored/` with
   exactly the audit's one-line fix and a recorded hash pin
   (`crates/sharks-vendored/VENDORED.md`).
2. **signet-threshold** (new crate): the only signet surface over
   the vendored crate — `split` / `recover` / `check_threshold`
   carrying conditions C2–C4, C6, C8.
3. **signet-file key groups** (determination §4.3): header tag
   `GROUPS = 5`; `seal_grouped` / `open_multi` / `rewrap_grouped` /
   `rotate_grouped` beside the ungrouped `rewrap` / `rotate`.
4. **Structured mode foundation** (`signet-file::structured`,
   `signetstruct/1`): value-level encryption, path-as-AAD,
   structure MAC, byte-exact round-trip.
5. **signetd, the real daemon**: `Daemon` (pinned CA public, holder
   key, one recipient keypair, act log), length-prefixed field
   framing over a Unix socket, env-only config, 0600 key-file
   discipline at startup. The tranche-1 scaffold and its
   `daemon_not_implemented` refusal are retired.
6. **signet-format**: `MAGIC_STRUCT` and the threshold/group/cert
   refusal codes (`threshold_invalid`, `shares_below_threshold`,
   `share_x_zero`, `share_duplicate_x`, `share_length_mismatch`,
   `group_threshold_unmet`, `cert_missing`, `cert_holder_mismatch`),
   each with a stable `as_str` name and a `from_name` round-trip —
   the daemon's wire format carries refusals by name.

## Audit conditions C1–C8

- **C1 — vendor 0.5.0 with the one-line fix; re-run the whole
  battery; pin the hash. DISCHARGED.** `diff -r` against the audit
  extraction: exactly one line differs, `src/math.rs:38`
  `Uniform::new_inclusive(1, 255)` → `(0, 255)` (the stale comment
  above it was left untouched to keep the diff one line; noted in
  VENDORED.md). Tree pin
  `87ae0b1a17c86d7f1002fb0a90f4f93965ff646309def934a4b7347b1c6f8ccf`
  (sha256 over the four per-file `"<sha256> src/<name>"` lines),
  enforced in-tree by signet-threshold's `vendored_tree_matches_the_pin`
  test. Battery re-run against the vendored bytes — every result
  matched the audit, no contradiction (the commission's stop
  condition did not trigger): `verify_gf.py` (LOG/EXP tables
  byte-match, exhaustive mul/div 0 mismatches, 0x11d irreducible,
  order of 2 = 255); harness copy at `sharks-audit/harness-vendored/`
  (KATs 6/6 incl. the 32-byte t=2 case; self round-trip PASS;
  **[ADV] lines digit-identical to the audit** — the raw crate
  still exhibits F2/F3/F4/F5 exactly as documented, which is the
  unconditioned-path half of the adversarial gate); independent
  Python recovery of crate-dealt shares 3/3 combinations
  (`sharks-audit/cross_recover.py`); vendored crate suite 14 unit +
  7 doc + the signet-added F1 integration test, all pass.
- **C2 — one dealing per secret; re-dealing = rotation.
  DISCHARGED.** signet-threshold exposes exactly one dealing
  operation (`split`); signet-file's `rotate` / `rotate_grouped`
  are the named rotation operations (open, then a fresh seal with
  a fresh key and a fresh dealing). `rewrap` never re-deals: it
  re-wraps the same shares under new recipients, payload bytes
  copied verbatim (asserted byte-identical in tests).
- **C3 — refuse threshold < 2 and empty secrets. DISCHARGED.**
  `check_threshold` refuses threshold < 2 (`threshold_invalid`),
  threshold > share count, and count > 255; `split` refuses an
  empty secret and secrets over 64 KiB. Tests:
  `threshold_below_two_is_refused`, `empty_secret_is_refused`,
  `seal_grouped` threshold-1 refusal at the file layer.
- **C4 — pre-recovery share hygiene. DISCHARGED.**
  `signet_threshold::recover` refuses, in order: fewer shares than
  the threshold (`shares_below_threshold`), any x = 0 share
  (`share_x_zero` — audit F2), duplicate x (`share_duplicate_x` —
  audit F3), and mixed share lengths (`share_length_mismatch`).
  Tests feed the audit's own attack shapes: the (0, 0xEE) crafted
  share and the (1,2,2) duplicate set both refuse by name.
- **C5 — shares only inside AEAD envelopes; reconstruction trusted
  only after unwrap/MAC. DISCHARGED.** In `seal_grouped` each
  share's y-bytes exist only as the plaintext of a signet-kem
  stanza (X25519 + ML-KEM-768, AEAD-sealed); the group header
  carries names, the threshold, share x-coordinates (not secret),
  and stanzas — never y-bytes. `open_multi` unwraps per group,
  recovers, and treats the recovered key as untrusted until
  `verify_header_mac` passes; the mixed-dealing splice test (file
  B's group stanza in file A, same recipients) recovers a wrong
  key and refuses at `header_mac_mismatch`. A bit-flipped group
  stanza refuses at unwrap, before recovery.
- **C6 — CSPRNG-only dealing; rand ≥ 0.8.6. DISCHARGED.**
  `split` calls only `Sharks::dealer` (thread_rng / ChaCha12); the
  seeded-PRNG doc pattern appears nowhere in signet code (the
  vendored crate's own unit tests use a seeded ChaCha — upstream
  test code, test-only, unchanged). Cargo.lock resolves the
  vendored crate's rand to **0.8.8**.
- **C7 — full lockfile pinning, ahash 0.4.8 named. DISCHARGED.**
  Cargo.lock is committed; the sharks dependency chain resolves
  hashbrown 0.9.1 → ahash **0.4.8** (the yanked 0.4.2–0.4.7 range
  avoided), rand 0.8.8. The vendored tree pin (C1) covers the one
  dependency that is source, not registry.
- **C8 — reconstructions in `Zeroizing`. DISCHARGED.**
  `recover` returns `Zeroizing<Vec<u8>>`; signet-file holds
  recovered keys in `Zeroizing` through the MAC check and payload
  decryption.

## Gates (verifier clause)

Expected count stated before the run: **119 tests** (tranche-1
baseline 60, +1 signet-format, +16 signet-file, +11
signet-threshold, +22 vendored sharks, +9 signetd over its 1
scaffold test), derived from `cargo test -- --list` per crate.

| Gate | State | Evidence |
|---|---|---|
| Full workspace suite | PASS 119/0 | `cargo test --workspace`, counted mechanically; re-run after fmt, still 119/0 |
| Clippy `--workspace --all-targets -- -D warnings` | PASS | clean; vendored crate carries manifest-level lint allows (its warnings are upstream's — see below) |
| rustfmt | PASS (signet crates) | vendored tree deliberately excluded: reformatting it would break the C1 pin |
| F1 regression (fixed copy) | PASS | `tests/f1_regression.rs`: >0 zero coefficients in 200 dealings × 32 positions |
| F1 positive control (stock revert) | **TRIPPED** | the same test run in /tmp against a copy with the line reverted to `[1, 255]` FAILS with its named message — the test bites |
| F2/F3/F4 vs unconditioned path | REPRODUCED | harness-vendored [ADV] lines digit-identical to the audit (raw crate still vulnerable, as documented) |
| F2/F3/F4 vs shipped path | PASS (refuse) | signet-threshold refusal tests by name |
| F5 bit-flip / splice | PASS (refuse) | stanza bit-flip refuses at unwrap; mixed-dealing splice refuses at `header_mac_mismatch` |
| Threshold drill (determination Phase-2 item, landed early) | PASS | 2-of-2 grouped file: one group alone → `group_threshold_unmet`; both → opens; 2-of-3 any-two |
| signetd custody control | **TRIPPED** | live binary: recipient key file at 0644 → startup refusal naming the permissions; at 0600 → serves, socket bound at 0600 |
| signetd drills | PASS | no cert → `cert_missing` + log line; expired → `cert_expired`; foreign CA → `cert_signature_invalid`; other holder → `cert_holder_mismatch`; wrong act class → `cert_act_class_denied`; lane-wall (nsfw → general) → `lane_wall_refusal`, nothing signed; happy-path attestation verifies offline; socket round-trip signs |
| Suite downgrade discipline | PASS (unchanged) | tranche-1 `suite_refused` / `suite_unknown` tests still green in the 119 |
| ML-KEM FIPS 203 ACVP vectors | ~~HELD-UNTESTED~~ **DISCHARGED 2026-12-20** | ~~carried from tranche 1, unchanged~~ **Struck 2026-12-20 (Rule 13): ACVP gate PASS 240/240 — see the ACVP discharge addendum at the end of this record.** |
| ML-DSA / suite W2 | NOT RUN | Phase-3 gate unchanged |

Vendored-crate warnings, listed not fixed: upstream
`u8::max_value()` deprecation and the legacy-numeric-constants
clippy note in `math.rs` — both upstream's; editing them would
break the one-line-diff property the C1 pin certifies. The
vendored manifest allows them by name (`deprecated = "allow"`,
clippy all/pedantic allow); `unsafe_code = "forbid"` holds.

## Deviation recorded (estate rule 13)

The tranche-1 remainder above promised signetd "peer credentials".
**That line is superseded**: signetd does not perform
SO_PEERCRED peer-credential checks. The syscall wrapper needs
libc, which this workspace's `#![forbid(unsafe_code)]` excludes;
the controls that bind instead are the socket in a 0700 runtime
directory with 0600 permissions, a CA-issued cert naming the
daemon's holder key for every act, a `decide()` pass, and the
pre-act log. Under the determination's T1 (same-uid) model,
peer credentials would not have bound the caller either way. The
reasoning is also carried in signetd's crate docs.

## Remainders (named)

- Structured mode: the format + round-trip + refusal discipline
  are landed; full YAML / JSON / TOML adapters are Phase-2 sweep
  work (the landed grammar covers ENV-style and simple config
  documents — the R2 workload's shape).
- The bloch integration lane (per the tranche-1 design note §8)
  is unblocked and next; whether `promote`-class acts additionally
  require a per-act Owner tap is an open question for that lane's
  commission, not decided here.
- Group membership changes beyond rewrap (adding/removing a
  whole group) are a full rotation by design; there is no
  group-set edit operation.
- Phase-2 file migration (age/SOPS estate files), disk-streaming
  seal/open, full label algebra in signet-policy: unchanged from
  the tranche-1 remainder list.

---

# Publication — signet goes public (2026-12-02, evening PT)

Owner ruling 2026-12-02 19:41 PT: signet is published as a PUBLIC
repository, conditional on a pre-flight sweep of the full history.
This addendum is the sweep record and the publication record. The
tranche history of record ends at `07ca8cc`; this addendum lands as
the publication commit on top of it.

## Pre-flight sweep (gate — PASSED; no real secrets found)

Method: every object in every commit (11 commits, 234 unique blobs,
229 trees) pattern-scanned — `git grep` across all revisions plus
`strings` over every binary blob — commit messages and commit
identities reviewed, and every hit manually classified
synthetic-fixture vs real. The stop condition (any real secret or
wrapped production key → halt for an Owner decision) did not trigger.

Per class:

- **PEM / OpenSSH private-key markers:** NONE in any revision.
- **Service token shapes** (GitHub, AWS, Google, Slack, OpenAI,
  GitLab patterns): NONE.
- **`signetca/1` payloads carrying real key bytes:** NONE — no static
  CA blob exists anywhere in the tree; every CA, holder, and
  recipient key exercised in tests is generated at runtime
  (`CaKeypair::generate()`, `HolderKey::generate()`, `Kp::generate()`).
- **Scrypt-wrapped keys:** NONE static. The only passphrases in the
  tree are literal test strings (`owner passphrase`,
  `right passphrase`, `wrong passphrase`, `passphrase`) wrapping keys
  generated inside the same test — synthetic fixtures, stated
  explicitly per the commission.
- **Static key material:** only public known-answer vectors —
  RFC 7748 §6.1, RFC 8032 §7.1 TEST 1, RFC 8439 §A.5, the FIPS 180-4
  empty-string digest — plus the vendored-tree pin digest (C1). The
  sharks audit harness's dealt shares
  (`sharks-audit/harness-vendored/crate_dealt_shares.json`) protect a
  deterministic synthetic pattern, `(0u8..32).map(|i| i ^ 0xA5)`,
  whose generator source sits beside the dump — synthetic fixture.
  The structured-mode tests seal an example document whose values
  are the canonical `correct horse battery staple` example string —
  synthetic fixture.
- **Estate-internal hostnames / IPs / paths:** no Tailscale IPs, no
  `.ts.net` names, no primo address or hostname, no owner-account
  paths. One disclosure class, non-secret: the committed
  audit-harness build artifacts under
  `sharks-audit/harness-vendored/target/` (338 objects — `.rlib`,
  `.rmeta`, `.d` files of public crates) embed `/home/hatch/...`
  build paths, the agent sandbox account on the build VM. They are
  published as-is with the history; the disclosure is recorded here
  so it is a record, not a surprise.
- **Personal data:** all commits are authored and committed as
  `Pax (signet tranche-1 lane) <pax@localhost>`. The only real email
  address in the tree is the upstream sharks author's public
  crates.io author field in the vendored manifest. No owner
  personal data anywhere in the history.

## Publication

- **Repo:** https://github.com/qompassai/signet — public, created
  2026-12-02 via the GitHub API (org `qompassai`, repo id 1481607570).
- **Push route:** Git Data API (blobs → trees → commits → ref),
  non-force, each created object's SHA checked against its local
  counterpart. Read-back verification is appended below as a
  postscript once the push completes.

## Publication postscript — read-back verification (2026-12-02)

- Push completed via the Git Data API: 235 blobs and 230 trees
  created, every returned SHA equal to its local counterpart; all
  12 commits recreated SHA-identical, so the remote history is
  bit-for-bit the local history. `refs/heads/main` created at
  `29167f194851da605c0d0d2071d5ef7fb0b8534e`.
- Bootstrap note: the Git Data API refuses an entirely empty
  repository, so the repo was seeded through the Contents API on a
  throwaway `seed-bootstrap` branch (one commit carrying this
  tree's own `.gitignore`). The default branch was then set to
  `main` and the seed branch deleted; no seed content survives in
  the published history.
- Read-back: repo public, default branch `main`; the commit set on
  `main` equals the local set (12/12, SHA-identical); the recursive
  tree at the head maps 468 blobs, path-for-path and SHA-for-SHA
  identical to the local tree, not truncated.
- Primo mirror `~/.GH/Qompass/signet` repointed from its bundle
  origin to `git@github.com:qompassai/signet.git` and fast-forwarded
  to the published head, tree clean.
- This postscript lands as the commit following `29167f1`. The bloch
  integration pins signet at the resulting head; the code content
  there is byte-identical to `07ca8cc` — only this RECORD.md
  differs.

---

# ACVP discharge — ML-KEM FIPS 203 known-answer gate (2026-12-20)

Owner ruling 2026-12-20 (M-13a / GQ-19a) commissioned the remainder
named since tranche 1: source the official ML-KEM ACVP vector file
from primary NIST sources and run it as a KAT gate. Landed on
branch `pax/signet-acvp-kat-20261220` in the primo mirror
(`~/.GH/Qompass/signet`); not pushed.

**Source (primary, per the KAT-from-primary-source rule).**
`usnistgov/ACVP-Server` @ `c719d09ba78c58c8a2083f0967c23fafb2e088bc`,
`gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/internalProjection.json`,
fetched 2026-12-20. Each download's `git hash-object` equals the
blob SHA the source repo publishes for it (keyGen
`e44d0d0d661b45e4feff80cea83dbd55ddc926b1`, encapDecap
`95d3aef93c4e183152e93992610190d00e05efdf`); SHA-256 and full
provenance in `crates/signet-kem/tests/vectors/PROVENANCE.md`.
The files are committed byte-for-byte under
`crates/signet-kem/tests/vectors/`.

**Gate.** `crates/signet-kem/tests/acvp_mlkem.rs` runs every case
in both files against the pinned `ml-kem` 0.3.4 — the implementa-
tion signet consumes — with exact case-count assertions (a
truncated file fails rather than passing on fewer vectors) and a
corruption control (`acvp_harness_detects_corruption`) proving
the comparisons bite. Counts, all parameter sets:

| Class | Run | Pass | Fail |
|---|---|---|---|
| keyGen AFT (seed -> ek + expanded dk, byte-exact) | 75 | 75 | 0 |
| encapsulation AFT (deterministic, c + k byte-exact) | 75 | 75 | 0 |
| decapsulation VAL (output k == file k, incl. implicit-rejection cases) | 30 | 30 | 0 |
| encapsulationKeyCheck VAL (modulus check accept/reject) | 30 | 30 | 0 |
| decapsulationKeyCheck VAL (H(ek) check accept/reject) | 30 | 30 | 0 |
| **Total** | **240** | **240** | **0** |

ML-KEM-768 alone (signet's parameter set): 80/80. Decapsulation
VAL semantics, established empirically before the gate was
written: for "modified ciphertext" cases the file's `k` is the
implicit-rejection secret, so output equality is the correct
expectation for all 30; `testPassed` marks the unmodified cases
and the gate asserts it agrees with the stated reason.

**Tree gates on the branch:** workspace suite 121 passed / 0
failed (the 119 of record + the 2 ACVP tests); clippy
`-p signet-kem --all-targets -- -D warnings` clean; rustfmt
clean. The only manifest change is a `serde_json` dev-dependency
for signet-kem (vector parsing; Cargo.lock gains the dev-only
serde_json chain — no runtime dependency changed).

**Remainder after this act:** none for ML-KEM ACVP. ML-DSA /
suite W2 remains NOT RUN (Phase-3 gate, untouched by this lane).

