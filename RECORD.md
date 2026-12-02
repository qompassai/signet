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
| ML-KEM FIPS 203 full ACVP known-answer vectors | HELD-UNTESTED | Only seed-determinism + encapsulate/decapsulate self-consistency ran; no ACVP vector file was sourced this tranche. The self-consistency control does not substitute for ACVP. |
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
