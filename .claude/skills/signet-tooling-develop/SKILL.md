---
name: signet-tooling-develop
description: >-
  Work on signet, the estate's clean-room post-quantum crypto tooling:
  hybrid X25519 + ML-KEM-768 file envelopes (signetfile/1), an offline
  passphrase-wrapped CA minting short-lived principal certs
  (signetcert/1), holder-signed attestations (signetatt/1), the pure
  decide() lane-wall policy, threshold key groups over a vendored
  sharks crate, and the signetd key-custody daemon. Use when editing
  signet code or records, working on the landed bloch principal
  integration, auditing a primitive or KAT, or checking tranche scope
  and gates. Trigger keywords: signet, signetd, signetfile,
  signetcert, signetatt, ML-KEM, suite W1, bloch-promoter cert,
  sharks threshold.
compatibility: Requires primo — the /opt/signet install of record, the qompassai/signet mirror under the primo GH home, and the Rust toolchain with the workspace Cargo.lock pins; signetd state is read and changed only on primo, and an unconfigured signetd invocation starts the daemon, so probes use the recorded routes only.
metadata:
  origin_lane: qompassai
  content_label: sfw
---

# Signet — clean-room PQ crypto tooling

Record of record: `~/workspace/signet-20261202/RECORD.md` (read it
before any signet work; it carries the tranche history, gate tables
and rule-13 deviations). Spec of record:
`~/workspace/pq-tooling-determination-20261202/DETERMINATION.md`.
Signet is **not** an MCP server — it is a crate family plus a
daemon (0 MCP tools); its estate role is closing the bloch
principal gap (the MCP stdio context carries no authenticated
principal). Live state below was re-derived from primo artefacts
on 2026-12-19 (GQ-05 refresh); the artefact trail is in
`references/live-census-20261219.md`.

## Install state (live, primo)

- Installed at primo `/opt/signet/` (`bin/`, `config/`, `specs/`,
  `tools/`); the daemon is `/opt/signet/bin/signetd` (build of
  2026-12-15, sha256 `7cfe00596107a407cc2d7cc3bfca88e3dd114bbaeeba243571eb2423854cfdc0`;
  the pre-XDG binary is kept beside it as
  `signetd.bak-20261215-xdg`).
- Version **0.1.0** — primo `/opt/signet/specs/server.json`,
  `/opt/signet/specs/agent-card.json`, and the mirror's
  `crates/signetd/Cargo.toml` all read 0.1.0. signetd has no
  `--version` flag in its source (no CLI parsing at all); do not
  probe it with unknown arguments — an unconfigured invocation
  tries to start the daemon.
- The specs pair is a discovery record authored 2026-12-11 from
  sourceCommit `2629b4c`, **not** install-generated — and it is
  stale on config: it still says "environment-only
  configuration", which the 2026-12-15 XDG landing superseded
  (below). Trust the binary and the mirror code over the card on
  config shape.
- Mirror: primo `~/.GH/Qompass/signet`. Local `main` sits at
  `10e54a6`, **behind origin/main by 2** (`6ce19f6` XDG config,
  `aeaf9dd` changeset ledger) at census time — read config truth
  from `origin/main`, not the local checkout.

## Non-negotiables

- **Clean room.** Formats/protocol designed from published specs and
  papers only; no reference-tool source. Byte-compat with age/SOPS
  is a non-goal.
- **No hand-rolled primitives.** Every primitive is an audited
  RustCrypto crate pinned in `Cargo.lock`. `#![forbid(unsafe_code)]`
  holds workspace-wide.
- **KATs enter from fetched primary sources only** (RFC texts), never
  from memory — the tranche-1 X25519 KAT written from memory failed
  against the crate and was caught by its own control; that is the
  standing lesson.
- **Fail closed, by name.** Suite byte 0x00 refuses as
  `suite_refused`, unknown bytes as `suite_unknown` — no fallback,
  ever. Every refusal is a stable snake-case `RefusalCode`.
- **No fallback identity.** In the bloch integration, a failed
  cert/attestation refuses the act; it never falls back to the
  git-identity/OS-user binding it replaces.

## Shape of the system

Workspace of 9 members (mirror `Cargo.toml`): the eight signet
crates below plus `crates/sharks-vendored`.

- `signet-format` — framing, magics (`signetfile/1`, `signetcert/1`,
  `signetatt/1`, `signetca/1`, `signetstruct/1`), bounded inputs,
  the closed refusal vocabulary.
- `signet-kem` — suite W1 wrap: ephemeral X25519 + ML-KEM-768,
  combiner HKDF-SHA-256 over both shared secrets with the full
  transcript as `info`.
- `signet-file` — envelope: per-recipient stanzas, header HMAC
  verified before any payload byte decrypts, STREAM chunking;
  grouped mode seals threshold shares **only inside AEAD stanzas**,
  and a recovered key is untrusted until the header MAC passes.
- `signet-cert` — offline CA (scrypt-wrapped at rest), Ed25519
  certs, lifetime hard-capped at 24 h (default 4 h).
- `signet-policy` — pure `decide()`; content labels join
  monotonically (`sfw` < `nsfw` < `nsfw-pure`); the lane wall denies
  by name with the remedy triple.
- `signet-attest` — holder-signed binding of content hash (computed
  by `sign`, never caller-supplied) + context + cert key-id +
  window + verdict id.
- `signet-threshold` — the only surface over the vendored sharks
  0.5.0 (one-line fix, tree hash pinned in-tree, re-dealing =
  rotation, threshold < 2 refused, reconstructions in `Zeroizing`).
- `signetd` — the only component holding unwrapped holder keys:
  Unix socket, 0600 key files enforced at startup, 0700 runtime
  dir, per-act log. It does **not** do SO_PEERCRED checks
  (recorded deviation in the tranche-2 record — do not re-add
  the claim).

## signetd configuration (landed shape, 2026-12-15)

Config is **no longer env-only**. Each of the five settings
(`socket`, `ca_public_hex`, `holder_key_file`,
`recipient_key_file`, `log_file`) resolves as:

`SIGNETD_*` env **>** `$XDG_CONFIG_HOME/signet/signet.toml`
(falling back to `$HOME/.config/signet/signet.toml`) **>**
compiled default.

Landed by commit `6ce19f6` on the signet repo's main (Owner
ruling 2026-12-15, XDG config for every server; the environment
keeps winning wherever set). A missing file applies defaults; a
malformed file is a named startup error; a missing required
value names both routes (e.g. "SIGNETD_CA_PUBLIC_HEX is not set
and signet.toml sets no ca_public_hex" — the installed binary's
actual refusal). The file never holds key material other than
the CA public key: holder and recipient keys stay in their own
0600 files, named by path. There are no CLI secrets.

## Bloch integration — LANDED (2026-12-02)

The integration the earlier skill described as "designed only"
landed the same evening it was designed
(`~/workspace/bloch-signet-integration-20261202/RECORD.md`):

- Bloch commit `d856a70` (`memory_promote` cert arm), merged by
  `5954235`, and **in bloch's `main`** today (verified by
  ancestry on the primo mirror); the landing was pushed —
  record read-back: remote main `cb2d6e1`, tree-identical.
- Landing gates: suite **160/0** at `d856a70`; **164/0** after
  the Owner-tap scoping commit `62882f2`.
- Live shape: primo `~/.GH/Qompass/bloch/src/signet.rs` (707
  lines) carries `SignetConfig::from_env`, wired into the
  `memory_promote` arm of bloch's `src/main.rs`. Sequence:
  propose unchanged → cert verify against the pinned CA →
  attestation via signetd → verify-before-move. When a CA pin
  is configured, a principal cert is **required** for every
  promotion (`principal_cert_missing`); the per-act Owner tap
  is required only for cross-lane and reclassification
  promotions (Owner ruling 2026-12-02 19:20 PT) — same-lane
  promotions proceed on cert + `decide()` alone.

## Held / not run (state them, never paper over them)

- ML-KEM FIPS 203 ACVP vectors: ~~HELD-UNTESTED~~ **RUN —
  240/240 PASS** (2026-12-20; primary NIST ACVP-Server vectors
  against the pinned ml-kem 0.3.4, landed on signet main
  `822dce0`). Self-consistency is no longer the basis.
- ML-DSA / suite W2: NOT RUN — Phase-3 gate; the ml-dsa crate is
  not yet a dependency.

## Publication state

Public repo `qompassai/signet` was created 2026-12-02 under an
Owner ruling conditional on a full-history pre-flight sweep (record
§Publication — no real secrets; all test keys are runtime-generated
or RFC vectors). Before touching the repo, check the publication
lane's current state in the record: if a landing is in flight,
census and skill work only — hold build-outs and name the hold.

## Guardrails

- Preconditions: the record of record and the spec of record are read before any signet work, and live state is re-derived from primo artefacts — the specs pair and any card are never trusted over the binary and the mirror code.
- Forbidden: hand-rolled cryptographic primitives (audited RustCrypto crates pinned in Cargo.lock only); KATs written from memory (fetched primary sources only); probing signetd with unknown arguments — an unconfigured invocation starts the daemon; any fallback from a refused suite byte or a failed cert/attestation to a weaker binding.
- Stop conditions: the /opt install, the mirror, and the record disagree about which build or config shape is live — state work stops and the disagreement is the report.
- Owner-escalation: key generation, cert issuance, and any change to what signetd serves are the Owner's acts; this skill develops and reads the tooling, it does not operate the trust root on its own motion.

## Outputs

- Artefacts: the signet crates and daemon as built, the format artefacts (signetfile/1 envelopes, certs, attestations) the tooling produces, and the live-census refresh in references/ when state is re-derived.
- Homes: the install lives at primo /opt/signet; source lives in the qompassai/signet mirror on primo; records of record live in the signet programme homes this skill cites.
- Formats: the signetfile/1 envelope and the stable snake-case RefusalCode set are the machine contracts — a refusal is reported by its code, never paraphrased into a generic error.
- Verification: KATs from fetched primary sources pass, the workspace builds under #![forbid(unsafe_code)], and any claimed live state is re-probed on primo in the same session.
- Failure output: the named refusal (suite_refused, suite_unknown, or the failing gate) with its evidence — never a silent fallback or a state claim carried from a stale card.
