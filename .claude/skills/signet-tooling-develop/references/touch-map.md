# Touch map — signet-tooling-develop

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - none named in the bundle text
mcp_tools:
  - ca_public_hex
  - check_promoter_cert
  - from_env
  - from_parts
  - holder_key_file
  - log_file
  - memory_promote
  - obtain_promotion_attestation
  - principal_cert_missing
  - recipient_key_file
  - suite_refused
  - suite_unknown
  - verify_returned_attestation
binaries:
  - signetd
paths_read:
  - $HOME/.GH/Qompass/bloch/src/signet.rs (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/pq-tooling-determination-20261202/DETERMINATION.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_CONFIG_HOME/signet/signet.toml (machine: per-machine binding)
  - /opt/signet/specs/agent-card.json (machine: primo)
  - /opt/signet/specs/server.json (machine: primo)
paths_written:
  - $HOME/.GH/Qompass/bloch (machine: hatch or primo (mirror trees exist on both))
  - $HOME/.GH/Qompass/signet (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/bloch-signet-integration-20261202/RECORD.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/signet-20261202/RECORD.md (machine: hatch or primo (mirror trees exist on both))
  - /opt/signet (machine: primo)
  - /opt/signet/ (machine: primo)
  - /opt/signet/bin/signetd (machine: primo)
  - /opt/signet/specs/ (machine: primo)
processes_services:
  - none named in the bundle text
sibling_skills:
  - none named in the bundle text
external_services:
  - github.com

provenance:
  generated_from: bundle text (text-extracted); skill was EXPLICIT tier in the 2026-12-20 census
  sources: SKILL.md, references/live-census-20261219.md, skill-card.md
  date: 2026-12-20
  verification: distilled from the bundle's existing explicit reference enumeration; checked against it 2026-12-20

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  rows:
    - binary: signetd
      provisioned_by: mcp-server
