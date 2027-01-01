# Signet — live census of record, 2026-12-19 (GQ-05 refresh)

Every load-bearing fact in SKILL.md traces to one of these
artefacts, read live on primo via read-only commands
(`primo-ssh`: cat, ls, rg, strings, sha256sum, git log/status/
show/merge-base) in the refresh act. No service was started —
signetd included — and the daemon binary was never invoked:
its source has no CLI parsing, so an unknown-argument probe
would attempt a daemon start.

## Artefacts read

1. **primo `/opt/signet/` layout**
   - `bin/`, `config/` (empty), `specs/`, `tools/` (empty).
   - `bin/signetd` — 1,086,848 bytes, 2026-12-15 23:00,
     sha256 `7cfe00596107a407cc2d7cc3bfca88e3dd114bbaeeba243571eb2423854cfdc0`.
   - `bin/signetd.bak-20261215-xdg` — 806,536 bytes, the
     pre-XDG binary kept beside it.
   - `strings bin/signetd` contains `signet.toml`,
     `XDG_CONFIG_HOME`, and the refusal fragment
     " is not set and signet.toml sets no " — the installed
     binary is the XDG-config build, not the env-only build.

2. **primo `/opt/signet/specs/agent-card.json`**
   - version `0.1.0`; name "Signet"; registryName
     `ai.qompass/signet`; implementation `signetd`;
     invocation command `/opt/signet/bin/signetd`, args `[]`,
     transport `unix-socket`.
   - generatedFrom: 2026-12-11, "fleet shape-cure lane C
     (authored from repo manifest + README; not
     install-generated)", sourceCommit `2629b4c`.
   - Its description still says "environment-only
     configuration" — **stale** against artefact 1 and
     artefact 4; named as a residual in SKILL.md.

3. **primo `/opt/signet/specs/server.json`**
   - name `ai.qompass/signet`, version `0.1.0`, package
     `signetd` (cargo) at `0.1.0`, repository
     `https://github.com/qompassai/signet`; same
     generatedFrom stamp and the same stale env-only
     description as the card.

4. **primo mirror `~/.GH/Qompass/signet`**
   - Local `main` = `10e54a6` ("scip: add standard SCIP
     recipe"), status `behind 2` vs origin/main.
   - `origin/main` = `aeaf9dd`; its parent `6ce19f6`
     ("signetd: read XDG config file signet.toml under the
     environment", 2026-12-15) — the XDG landing is on the
     remote main, not only on
     `origin/pax/xdg-config-signet-20261215` (which points
     at the same `6ce19f6`).
   - `git show 6ce19f6` diff: all five settings resolve
     env > `$XDG_CONFIG_HOME/signet/signet.toml` > compiled
     default; keys `socket`, `ca_public_hex`,
     `holder_key_file`, `recipient_key_file`, `log_file`;
     missing file = defaults, malformed file = named
     startup error, required-value errors name both routes.
   - Local `main:crates/signetd/src/main.rs` still carries
     the pre-XDG "environment only" header — a checkout
     artefact of the behind-2 state, not the landed shape.
   - Workspace `Cargo.toml`: 9 members (signet-format,
     signet-kem, signet-file, signet-cert, signet-policy,
     signet-attest, signet-threshold, sharks-vendored,
     signetd); edition 2024; `unsafe_code = "forbid"`.
   - `crates/signetd/Cargo.toml`: version `0.1.0`.

5. **primo mirror `~/.GH/Qompass/bloch` (integration)**
   - `src/signet.rs` exists, 707 lines: `SignetConfig`
     (`from_env`, `from_parts`), `check_promoter_cert`,
     `obtain_promotion_attestation`,
     `verify_returned_attestation`; header states the
     posture — CA pin configured ⇒ cert required for every
     promotion, no git-identity fallback when a cert is
     presented.
   - `src/main.rs`: `SignetConfig::from_env()` wired in the
     `memory_promote` arm (the "Signet identity arm"
     comment block).
   - `git merge-base --is-ancestor d856a70 main` ✓ and
     `5954235` (the integration merge) ✓ — the landing is
     in bloch's current `main` (HEAD `a2acfb8` at census).

6. **hatch `~/workspace/bloch-signet-integration-20261202/RECORD.md`**
   (history, not live state)
   - Landing 2026-12-02: commit `d856a70`, suite **160/0**;
     Owner-tap scoping commit `62882f2` (tap only for
     cross-lane / reclassification promotions, Owner ruling
     2026-12-02 19:20 PT), final suite **164/0**.
   - Push read-back: remote main `cb2d6e1`, head tree
     identical, 254 blobs identical — the integration is
     pushed, not local-only.

## Superseded pre-refresh claims (struck)

- "Bloch integration: designed in the record… a separate lane
  after signetd tranche 2; bloch behaviour is unchanged until
  that lane lands" → landed 2026-12-02 (`d856a70`, merged,
  pushed, in bloch main; gates 160/0, then 164/0).
- "signetd — env-only config" → env > XDG `signet.toml` >
  defaults, landed `6ce19f6` (2026-12-15) and present in the
  installed `/opt` binary; the specs pair still carries the
  old wording (residual, artefact 2/3).
- Skill carried no install state at all → /opt layout,
  0.1.0, binary sha256 and the mirror's behind-2 state now
  recorded from live artefacts.

## Held states re-verified as unchanged

- ML-KEM FIPS 203 ACVP vectors HELD-UNTESTED and ML-DSA /
  suite W2 NOT RUN: the L12 grill found skill and signet
  record in exact agreement; neither was re-run or moved in
  this refresh.
