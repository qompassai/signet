# ACVP ML-KEM vector provenance

These two files are the official NIST ACVP known-answer vectors for
ML-KEM (FIPS 203), copied **byte-for-byte** from the ACVP server's
own repository — the primary source. No vector was written from
memory or transcribed (the standing KAT rule: vectors enter this
tree from a fetched primary source or not at all).

- Source repository: `usnistgov/ACVP-Server` (NIST), commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc` ("RELEASE/v1.1.0.44",
  2026-12-01).
- Fetched 2026-12-20 from:
  - https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
  - https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
- `ML-KEM-keyGen-FIPS203-internalProjection.json`
  - 558,841 bytes; SHA-256 `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713`
  - Git blob SHA (as published by the source repo): `e44d0d0d661b45e4feff80cea83dbd55ddc926b1` — the downloaded file's `git hash-object` matched it exactly.
  - Header: algorithm ML-KEM, mode keyGen, revision FIPS203, vsId 42, isSample false.
  - Content: 75 keyGen AFT cases (25 per parameter set: 512 / 768 / 1024).
- `ML-KEM-encapDecap-FIPS203-internalProjection.json`
  - 1,466,549 bytes; SHA-256 `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055`
  - Git blob SHA (as published by the source repo): `95d3aef93c4e183152e93992610190d00e05efdf` — the downloaded file's `git hash-object` matched it exactly.
  - Header: algorithm ML-KEM, mode encapDecap, revision FIPS203, vsId 42, isSample true.
  - Content: 165 cases — 75 encapsulation AFT (25 per set),
    30 decapsulation VAL (10 per set), 60 key-check VAL
    (encapsulationKeyCheck + decapsulationKeyCheck, 10 per set each).

The `internalProjection` form carries each case's inputs and expected
outputs in one document, which is why it was chosen over the
prompt/expectedResults split. The per-file `isSample` flags are
recorded above exactly as the files declare them; these gen-val
files are the ACVP server's published vector sets and the only
public primary-source distribution of ACVP ML-KEM vectors
(production vector sets are issued per-lab through the ACVP service
and are not published).

Run by `crates/signet-kem/tests/acvp_mlkem.rs`; see the signet
record (RECORD.md, ACVP addendum 2026-12-20) for the gate counts.
