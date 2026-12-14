# Capability doc — signet

- **Server:** signet 0.1.0 (`ai.qompass/signet`)
- **Implementation:** none — no MCP implementation exists in this tree (no rmcp, no `ServerHandler`, no `get_info`; see the header finding)
- **Protocol era:** 2026-07-28 (the era the agent card claims; the daemon itself speaks no MCP)
- **Transport:** unix socket (agent card) — contradicted by `server.json`, which declares stdio (see §6 gap 2)
- **Surface of record:**
  - The installed daemon at `/opt/signet/bin/signetd` (live probe attempted 2026-12-11; see the header finding)
  - The specs at `/opt/signet/specs/` (`server.json` + `agent-card.json`, authored from the repo 2026-12-11, `sourceCommit` `2629b4c`, explicitly "not install-generated")
  - This repo's source at local `main` tip `295851a`
- **Evidence rule:** every claim below traces to the live probe attempt (2026-12-11) or to source in this tree — file named where it matters.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.
- **Header finding — signet is not an MCP server:**
  - A live probe spawned the card invocation (`/opt/signet/bin/signetd`, no args) and sent `server/discover`, `tools/list`, `prompts/list`, `resources/list`, and `resources/templates/list` over stdio with the era `_meta` (`io.modelcontextprotocol/protocolVersion` + `clientCapabilities`).
  - The binary answered nothing: exit 1, stdout empty, stderr `signetd: SIGNETD_CA_PUBLIC_HEX is not set`.
  - In source, `crates/signetd/src/main.rs` loads custody material from environment only (`SIGNETD_CA_PUBLIC_HEX`, `SIGNETD_HOLDER_KEY_FILE`, `SIGNETD_RECIPIENT_KEY_FILE`), binds a `UnixListener`, and serves a binary length-prefixed framing (`crates/signetd/src/lib.rs`, `serve()` / `encode_request` / `decode_request`) — never JSON-RPC, never stdio.
  - No further live probe is possible within this doc's commission: starting the daemon requires loading real holder/recipient key files, and probing is list/discover only — no signing verb was called and no key material was loaded or created.
  - **This doc is therefore source-derived for the surface, with the failed live probe as the evidence for the absence** — the daemon's real surface is exactly two gated acts (`DaemonRequest::SignAttestation`, `DaemonRequest::UnwrapStanza` in `crates/signetd/src/lib.rs`), plus the library crates behind them.
  - Every MCP-shaped section below states the no-surface verdict plainly and gives the recommended shape for the day an MCP wrapper is commissioned — as draft only.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — signet

    - **Server:** signet 0.1.0 (`ai.qompass/signet`)
    - **Implementation:** none — no MCP implementation exists in this tree
    - **Protocol era:** 2026-07-28 (claimed by the card; the daemon speaks no MCP)
    - **Transport:** unix socket (agent card); `server.json` declares stdio
    - **Surface of record:** the installed daemon at `/opt/signet/bin/signetd` (probe attempted 2026-12-11, exit 1 on missing custody env)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Use signet only through signetd's two gated acts — sign_attestation and unwrap_stanza over its local unix socket: there is no MCP tool surface, and no act runs without a CA-issued principal cert and a signet_policy decide() pass.\n…\nPolicy facts (origin_lane, content_label, target, act_class) are asserted by the caller and fed to decide() verbatim; never invent or upgrade them to make a denied act pass. An attestation binds the content hash, context, cert key-id, window, and verdict id exactly as presented."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as a future signet MCP wrapper would enter it):
    ```json
    "tools": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** undeclared — there is no discover result at all
    - **Recommended:** declare `{}` only in the same act that lands an MCP wrapper serving the two daemon acts as tools
    - **Why:** the daemon's two acts exist (`crates/signetd/src/lib.rs`), but no MCP handler serves them; declaring tools today would advertise a surface no process answers on.
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one act's row, mapped to the profile a wrapper should carry):
    ```markdown
    | sign_attestation (DaemonRequest::SignAttestation) | n/a — not an MCP tool | F | F | F | F | Mints a new signetatt/1 and appends an act-log line before the act; additive, not a pure read. |
    ```
    ```json
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve, if a wrapper ever grew a prompt):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "attest" },
          "argument": { "name": "act_class", "value": "pro" } } }

    ← { "result": { "completion": {
          "values": ["promote"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as this doc states it):
    ```markdown
    - **Verdict: none.** There is no MCP surface at all — no prompts, no resource templates, and no `completion/complete` handler a client could call.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration — the verify verdict, §5 candidate 1):
    ```json
    "outputSchema": { "type": "object", "properties": { "valid": { "type": "boolean" }, "content_sha256": { "type": "string" }, "key_id": { "type": "string" }, "decide_verdict_id": { "type": "string" } }, "required": ["valid", "content_sha256", "key_id"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. No MCP server exists.**
      - The card and `server.json` enrol signet as an MCP server; `signetd` implements no MCP at all.
      - Fix: correct the enrolment to a non-MCP daemon, or commission an MCP wrapper — an Owner act either way.
    ```

---

## 1. Instructions

- **Current state: none — and none is possible today.**
  - There is no `server/discover` result to carry an `instructions` field: the probe (§ header) returned no result at all.
  - In source, no `get_info` exists anywhere in the tree; `crates/signetd` exposes a library `Daemon` type and a socket binary, not a protocol handler.
- **Counts:** 1,786 chars total; first line 229 chars.
- **Draft status: DRAFT ONLY** — the string below is written for the day an MCP wrapper over signetd is commissioned; nothing enters it anywhere today.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Use signet only through signetd's two gated acts — sign_attestation and unwrap_stanza over its local unix socket: there is no MCP tool surface, and no act runs without a CA-issued principal cert and a signet_policy decide() pass.\nSignet is the estate's post-quantum signing and attestation daemon, not an MCP server: signetd (crates/signetd) holds the unwrapped holder key and one recipient keypair, loaded at startup from 0600 key files named by SIGNETD_HOLDER_KEY_FILE and SIGNETD_RECIPIENT_KEY_FILE, with the offline CA's public half pinned in SIGNETD_CA_PUBLIC_HEX. The CA seed never enters the daemon.\nCall sign_attestation only when you hold a signetcert/1 cert naming this daemon's holder key, carrying the requested act class, inside its window (4 h default, 24 h cap), plus a decide() verdict id to bind into the signetatt/1. Call unwrap_stanza only for a stanza addressed to the daemon's recipient keypair, with a cert carrying the unwrap act class.\nSkip signet entirely for general file encryption, ad-hoc signatures, or any act without a cert: seal/open, CA issuance, and threshold splitting are library operations in signet-file, signet-cert, and signet-threshold, run offline by their own callers — signetd exposes none of them.\nRead every refusal by its RefusalCode name — cert_missing, cert_expired, cert_holder_mismatch, lane_wall_refusal — and stop: a refusal is logged and final for that request, never a reason to retry with altered policy facts, a different context, or a wider window.\nPolicy facts (origin_lane, content_label, target, act_class) are asserted by the caller and fed to decide() verbatim; never invent or upgrade them to make a denied act pass. An attestation binds the content hash, context, cert key-id, window, and verdict id exactly as presented."
```

- **Drafting notes** — each forced by the source surface:
  - The draft names exactly two acts because `DaemonRequest` has exactly two variants (`crates/signetd/src/lib.rs`); the wider PQ surface (envelope seal/open in `signet-file`, hybrid X25519 + ML-KEM-768 wrap in `signet-kem`, CA issuance in `signet-cert`, Shamir splitting in `signet-threshold`) is library API, not daemon surface, and the string says so as a skip rule.
  - The gate order in the string (cert first, then `decide()`, then the act, logged before it runs) is the daemon's own order in `Daemon::handle` / `verify_cert` (`crates/signetd/src/lib.rs`).
  - The refusal names are the snake-case `RefusalCode` names from `crates/signet-format/src/lib.rs` (`CertMissing` → `cert_missing`, `CertExpired` → `cert_expired`, `CertHolderMismatch` → `cert_holder_mismatch`, `LaneWallRefusal` → `lane_wall_refusal`).

## 2. Capability declarations

- **Source:** the live probe (no discover result exists) and the code (no handler exists to declare anything).
- **Current declarations, as returned:**
  - None — there is no discover result. The object below is what a client would need and does not get:

```json
"capabilities": null
```

- **Net:**
  - Every field below is undeclared for the same root reason: there is no MCP server process to declare it.
  - The recommendations are therefore conditional throughout — each takes effect only in the act that lands an MCP wrapper over signetd, which is §6 gap 1's Owner decision.
  - The agent card's own `extensions` entry (`https://qompass.ai/extensions/mcp-interface/v1`) is a discovery record about the card, not an MCP capability declaration, and is not counted as one here.

### completions

- **Current:** undeclared — no server exists to declare it
- **Recommended:** stay undeclared, including in a future wrapper, until a prompt or resource-template surface exists
- **Why:**
  - No surface exists for completions to attach to: there are no prompts and no resource templates (see §4).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — signet enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared — no server exists to declare it
- **Recommended:** stay undeclared
- **Why:**
  - The daemon offers no experimental, non-standard MCP capability; it offers no MCP capability of any kind.
  - Its real protocol (binary framing over a unix socket) is not an MCP experimental feature and must not be dressed as one.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (signet enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** undeclared — no discover result exists
- **Recommended:** stay undeclared
- **Why:**
  - No MCP Apps (UI) surface exists: no board resource, no `_meta.ui` link, no `src/app.rs` in this tree.
  - The card's `io.modelcontextprotocol/ui`-adjacent enrolment language belongs to the card format, not to a live declaration; nothing backs an extensions claim.
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter** (signet enters nothing):

```json
"extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared — no server exists to declare it
- **Recommended:** stay undeclared
- **Why:**
  - The daemon emits no `notifications/message`; its startup and refusal lines go to stderr and to its append-only act log file (`SIGNETD_LOG_FILE`, `crates/signetd/src/lib.rs` `record()`), neither of which is MCP logging.
  - Logging is also deprecated in the 2026-07-28 era.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (signet enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared — no server exists to declare it
- **Recommended:** stay undeclared
- **Why:**
  - The daemon defines no prompts; there is no `prompts/list` handler to answer the probe (the probe received no answer at all, because the process exited).
  - Caller guidance belongs in `instructions` (§1), not in prompt templates that do not exist.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (signet enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** undeclared — no server exists to declare it
- **Recommended:** stay undeclared
- **Why:**
  - The daemon serves no resources; there is no `resources/list` handler.
  - Its objects (`signetfile/1`, `signetcert/1`, `signetatt/1`, `signetca/1` — magics in `crates/signet-format/src/lib.rs`) are binary formats exchanged as request/response fields, not MCP resources with URIs.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter** (signet enters nothing):

```json
"resources": {}
```

### tools

- **Current:** undeclared — no server exists to declare it
- **Recommended:** declare `{}` only in the same act that lands an MCP wrapper serving the two daemon acts as tools
- **Why:**
  - The two acts exist and are fully implemented (`DaemonRequest::SignAttestation`, `DaemonRequest::UnwrapStanza`; `Daemon::handle` in `crates/signetd/src/lib.rs`) — the behaviour a `tools` declaration would point at is real.
  - But no MCP handler serves them today, so declaring `tools` now would advertise a surface no process answers on.
  - No `listChanged` in the recommendation — a wrapper's tool list would be fixed per build, so the flag's absence would be accurate.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter** (a future wrapper only — signet enters nothing today):

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed daemon — **0 tools**, because the probe received no response and no MCP handler exists in source.
- **The full live surface, mapped:** the daemon's two acts are the closest analogue to tools this server has, so the table below covers both, with the annotation profile a future MCP wrapper should carry for each — derived from what each act does in `Daemon::handle` (`crates/signetd/src/lib.rs`).
- **Defaults:** "spec default" is the only current value available for every row, because nothing is declared — and the defaults are actively wrong for both acts (see the caveat and the table notes).
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the sign profile** (recommended for a wrapped `sign_attestation`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
```

- **What you enter — the unwrap profile** (recommended for a wrapped `unwrap_stanza`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### MCP tools

- **Verdict:** the live `tools/list` surface is empty by absence — there is no handler, not an empty list.
- **Why it matters:** a client applying spec defaults to a hypothetical wrapped surface would start from destructive **true** and openWorld **true** for both acts — the opposite of the truth for a closed, local, custody-holding daemon. That inversion is why a wrapper must set all four hints explicitly from birth.

| Tool | readOnly | destructive | idempotent | openWorld | Justification |
|---|---|---|---|---|---|
| _(none — no MCP tools exist)_ | — | — | — | — | No `tools/list` handler exists in source and the live probe received no answer; the count is 0, not a list that happens to be empty. |

### Daemon acts (the real surface, mapped to the profiles a wrapper should carry)

| Act (source variant) | readOnly | destructive | idempotent | openWorld | Justification (from `crates/signetd/src/lib.rs`) |
|---|---|---|---|---|---|
| sign_attestation (`DaemonRequest::SignAttestation`) | F | F | F | F | Not read-only: `Daemon::handle` appends an act-log line *before* the act (and for every refusal), then mints a new `signetatt/1` binding content hash, context, cert key-id, window, and the caller's `decide()` verdict id. Additive only — it overwrites and deletes nothing, so destructive F. Not idempotent — each call appends a further log line and mints a further attestation, so a repeat is not the same call. Closed world — the only entities are the pinned CA, the daemon's own holder key, and the presented cert. |
| unwrap_stanza (`DaemonRequest::UnwrapStanza`) | F | F | F | F | Not read-only in the strict spec sense: the act-log append precedes the unwrap, so the call modifies the daemon's environment even though it changes no key or file state. Additive only — it returns the 32-byte file key for one stanza addressed to the daemon's recipient keypair and destroys nothing, so destructive F. Not idempotent — the repeated log append is an additional effect. Closed world — one pinned CA, one held recipient keypair, local socket only; there is no network listener anywhere in the daemon. |

- **Both acts are gated identically, in order** (`Daemon::handle`, `verify_cert`):
  - The presented `signetcert/1` is verified against the pinned offline CA, must name *this daemon's* holder key (`cert_holder_mismatch` otherwise), and must carry the requested act class.
  - `signet_policy::decide()` — the pure policy gate in `crates/signet-policy/src/lib.rs` — must allow the caller-asserted policy facts.
  - The act-log line is written before the act runs, and for every refusal, naming its `RefusalCode`.
- **What is deliberately NOT in the table:**
  - The library crates (`signet-file` seal/open/rewrap/rotate, `signet-cert` issue, `signet-kem` wrap/unwrap, `signet-threshold` split/recover, `signet-attest` sign/verify) are in-process Rust APIs with their own callers; they are not daemon acts, and a wrapper must not silently promote them to tools — several of them (CA issuance above all) belong offline by construction.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - There is no MCP surface at all: no prompts, no resource templates, and no process that could answer `completion/complete` (the live probe received no answer to any method).
  - There is no argument surface a completions handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - A future wrapper's acts take an `act_class` string and a principal name, both chosen from small server-known sets (the cert's act classes in `crates/signet-cert/src/lib.rs`; the policy act classes fed to `decide()`).
  - But completions do not apply to tool arguments — only to prompt arguments and resource-template variables.
  - If a wrapper ever grows a prompt (e.g. an "attest" prompt taking an act-class argument), that argument becomes the first real candidate, completing from the daemon's known act classes.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — signet serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "attest" },
      "argument": { "name": "act_class", "value": "pro" } } }

← { "result": { "completion": {
      "values": ["promote"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The current state:**
  - No tool declares `outputSchema` and nothing returns `structuredContent` — because there are no MCP tools (0 of 0).
  - The daemon's own protocol is already structured, in its own way: `DaemonResponse` (`Signed(Vec<u8>)` / `Unwrapped(Vec<u8>)` / `Refused(RefusalCode)`, `crates/signetd/src/lib.rs`) is a closed, binary-framed enum, and every refusal is a named code from the closed `RefusalCode` vocabulary (`crates/signet-format/src/lib.rs`) — never a free-form string.
  - So the candidates below are for a future MCP wrapper: which of its results should be `structuredContent` under an `outputSchema`, and which must stay binary.
- **Recommendation:** if a wrapper is built, declare `outputSchema` for the verify verdict and the sign receipt first — both are small, stable, self-describing shapes whose fields already exist as named accessors in source.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — a verify verdict** (a wrapped `Attestation::verify`, `crates/signet-attest/src/lib.rs`)
  - The verified `Attestation` already exposes exactly these fields as accessors: `content_sha256()`, `context()`, `key_id()`, `decide_verdict_id()`, plus its issued/expiry window.
  - This is the highest-value structured shape on the whole surface: a caller deciding whether to trust an attestation should consume a verdict as data, not parse prose.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "valid": { "type": "boolean" }, "content_sha256": { "type": "string", "description": "hex, 32 bytes" }, "context": { "type": "string" }, "key_id": { "type": "string", "description": "hex" }, "decide_verdict_id": { "type": "string" }, "issued_at": { "type": "integer" }, "expires_at": { "type": "integer" } }, "required": ["valid", "content_sha256", "key_id"] }
```

- **Candidate 2 — sign_attestation receipt** (a wrapped `DaemonRequest::SignAttestation`)
  - The attestation bytes themselves stay binary (below); the *receipt* — which hash, which cert key-id, which window, which verdict id — is structured and safe to return as data.
  - Field set per `AttestationRequest` + `Attestation` (`crates/signet-attest/src/lib.rs`) and the daemon's log line shape (`ok sha256=<first 8 bytes hex>` in `handle_sign`).
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "content_sha256": { "type": "string", "description": "hex, 32 bytes" }, "key_id": { "type": "string", "description": "hex" }, "context": { "type": "string" }, "decide_verdict_id": { "type": "string" }, "issued_at": { "type": "integer" }, "expires_at": { "type": "integer" }, "attestation_bytes": { "type": "string", "description": "base64 signetatt/1 bytes" } }, "required": ["content_sha256", "key_id", "attestation_bytes"] }
```

- **Candidate 3 — the refusal shape** (every wrapped act, on failure)
  - Refusals are already a closed vocabulary; a wrapper should surface the code as structured data beside the `isError` flag, so a client can branch on `cert_expired` vs `lane_wall_refusal` without string matching.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "refusal_code": { "type": "string", "description": "snake-case RefusalCode name, e.g. cert_missing, cert_expired, cert_holder_mismatch, lane_wall_refusal" } }, "required": ["refusal_code"] }
```

- **What stays binary, deliberately:**
  - **The unwrapped file key** (`DaemonResponse::Unwrapped`, 32 bytes): it is secret key material crossing the local socket by design (§4.4 of the daemon's design of record, per the `lib.rs` header). It must never ride in `structuredContent`, logs, or any shape a client might persist or display; a wrapper, if one is ever built, returns it as an opaque binary payload under the same custody discipline as the socket — or does not wrap the unwrap act at all.
  - **The attestation bytes** (`signetatt/1`) and stanza bytes: versioned binary formats with their own strict framing (`crates/signet-format/src/lib.rs`); they travel as base64 fields inside the receipt (candidate 2), never as a re-serialised JSON re-encoding of their internals.
  - **CA and holder key material:** never a candidate for any output shape, in any form — the CA seed never enters the daemon process at all, by construction.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. No MCP server exists — the enrolment misdescribes the surface.**
  - The agent card and `server.json` enrol signet as an MCP server of the 2026-07-28 era, but `signetd` implements no MCP: the live probe exits on missing custody env, and no rmcp / `ServerHandler` / `get_info` / `tools/list` exists anywhere in the tree.
  - A client wiring itself from the card gets a custody-holding unix-socket daemon with a binary protocol — not a tool surface.
  - Fix (Owner act, either way): correct the enrolment to describe a non-MCP daemon, **or** commission an MCP wrapper over the two daemon acts. This doc's §§1–5 give the wrapper its draft shape; neither fix is a doc change.
- **2. The two enrolment records contradict each other on transport.**
  - `agent-card.json`'s invocation says `"transport": "unix-socket"`; `server.json`'s package says `"transport": { "type": "stdio" }`.
  - The source sides with the card: `crates/signetd/src/main.rs` binds a `UnixListener` and never reads stdio.
  - Fix: make `server.json` match the daemon (or drop the package transport claim) in the same act that resolves gap 1.
- **3. No `instructions` — and no field to carry one.**
  - Every client session currently meets signet as a bare card entry; the non-obvious rules (cert-first gating, `decide()` as the single gate, refusal finality, library-vs-daemon boundary) have nowhere to live.
  - Fix: the §1 string (1,786 chars, first line 229) enters with the wrapper of gap 1 — draft only until then.
- **4. No structured MCP output — `outputSchema` / `structuredContent` on 0 of 0 tools.**
  - The daemon's responses are already a closed structured enum with a named refusal vocabulary; only the MCP-shaped declaration is missing, because the MCP layer is.
  - Fix: with the wrapper, declare the §5 verify verdict and sign receipt first; keep the unwrapped file key binary forever.
- **5. Annotations undeclared — spec defaults invert the truth for both acts.**
  - Were a client to apply defaults-plus-hints logic to a naïvely wrapped surface, both acts would read as destructive, open-world writes.
  - Fix: a wrapper sets the §3 profiles (F / F / F / F for both acts) explicitly from birth.
- **6. The specs are authored, not install-generated — and already behind the tree.**
  - `/opt/signet/specs/` stamps `sourceCommit` `2629b4c` (the `origin/main` tip) and says so honestly ("authored from repo manifest + README; not install-generated"), while local `main` carries a further commit (`295851a`, signet-policy Kani harnesses) and the mirror checkout itself is ahead 1 / behind 1 against origin.
  - Fix: regenerate the specs from the installed build at its next install, or accept the authored record as discovery-only and say so on the card — an Owner call at gap 1's resolution.
- **Everything else probed needs no work:**
  - The daemon's gate order (cert → `decide()` → log-before-act) is implemented and test-covered in source.
  - The refusal vocabulary is closed and named; no free-form error strings cross the socket.
  - The library crates behind the daemon are complete Phase-1 surfaces with their own records (`RECORD.md`, `SHARKS-AUDIT.md`) — they are not gaps in this doc's scope.
