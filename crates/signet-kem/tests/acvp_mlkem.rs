//! ACVP ML-KEM (FIPS 203) known-answer gate.
//!
//! Runs the official NIST ACVP vector files in `tests/vectors/`
//! (provenance: `tests/vectors/PROVENANCE.md` — sourced byte-for-byte
//! from `usnistgov/ACVP-Server`, never written from memory) against
//! the `ml-kem` crate exactly as this workspace pins and consumes it.
//! Signet's own surface is ML-KEM-768 (suite W1); the files carry all
//! three parameter sets and the gate runs all three, because the
//! pinned crate is the implementation under test.
//!
//! Vector classes (240 cases total):
//! - keyGen AFT (75): seed `d || z` -> `from_seed`; the derived
//!   encapsulation key and expanded decapsulation key must equal the
//!   file's `ek` / `dk` byte-for-byte.
//! - encapsulation AFT (75): `encapsulate_deterministic(m)` against
//!   the file's `ek` must reproduce the file's ciphertext `c` and
//!   shared secret `k` byte-for-byte.
//! - decapsulation VAL (30): decapsulating the file's `c` under the
//!   file's `dk` must output the file's `k` for **every** case. For
//!   the "modified ciphertext" cases (`testPassed == false`) the
//!   file's `k` is the implicit-rejection secret, so equality is
//!   still the correct expectation; `testPassed` records whether the
//!   ciphertext was left unmodified, and this gate asserts that flag
//!   agrees with the stated reason. (Semantics established
//!   empirically against these files, 2026-12-20.)
//! - key checks VAL (60): `EncapsulationKey::new` must accept
//!   exactly the encapsulation keys the file marks `testPassed`
//!   (the failures are the FIPS 203 modulus check), and
//!   `DecapsulationKey::from_expanded_bytes` must accept exactly the
//!   decapsulation keys the file marks `testPassed` (the failures
//!   carry a modified `H(ek)`).
//!
//! The expanded decapsulation-key encoding is deprecated upstream
//! since ml-kem 0.3.0 in favour of seeds; it is used here because
//! the ACVP files specify keys in expanded form and the decapsulation
//! and key-check classes cannot be exercised without importing
//! them. Signet's own code paths remain seed-based.
//!
//! `acvp_harness_detects_corruption` is the positive control: it
//! corrupts a vector and a seed and asserts the comparisons bite,
//! so a harness that silently compared nothing could not pass.

#![allow(deprecated)]

use ml_kem::{Decapsulate, ExpandedKeyEncoding, Key, KeyExport, Seed};
use serde_json::Value;

const KEYGEN_FILE: &str = "ML-KEM-keyGen-FIPS203-internalProjection.json";
const ENCAPDECAP_FILE: &str = "ML-KEM-encapDecap-FIPS203-internalProjection.json";

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "hex field with odd length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex field"))
        .collect()
}

fn field<'a>(case: &'a Value, name: &str) -> &'a str {
    case[name]
        .as_str()
        .unwrap_or_else(|| panic!("case missing string field {name}"))
}

fn load(file: &str) -> Value {
    let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let doc: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    assert_eq!(doc["algorithm"], "ML-KEM", "{file}: algorithm");
    assert_eq!(doc["revision"], "FIPS203", "{file}: revision");
    doc
}

/// Test groups of one class: for keyGen/encapDecap AFT groups the
/// discriminator is the parameter set; the VAL groups also split by
/// `function`. Groups are selected by their declared fields, never
/// by position.
fn groups<'a>(doc: &'a Value, function: Option<&str>) -> Vec<&'a Value> {
    doc["testGroups"]
        .as_array()
        .expect("testGroups array")
        .iter()
        .filter(|g| match function {
            Some(f) => g["function"].as_str() == Some(f),
            None => g["function"].is_null(),
        })
        .collect()
}

macro_rules! run_set {
    ($m:path, $kg:expr, $ed:expr, $label:expr, $failures:expr) => {{
        use $m::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey};
        let mut counts = [0u32; 5]; // keyGen, encap, decap, ekCheck, dkCheck
        // keyGen AFT
        for g in groups($kg, None) {
            if g["parameterSet"].as_str() != Some($label) {
                continue;
            }
            for t in g["tests"].as_array().unwrap() {
                counts[0] += 1;
                let mut seed = Seed::default();
                let mut sd = hex_decode(field(t, "d"));
                sd.extend_from_slice(&hex_decode(field(t, "z")));
                seed.copy_from_slice(&sd);
                let dk = DecapsulationKey::from_seed(seed);
                if dk.encapsulation_key().to_bytes().as_slice() != hex_decode(field(t, "ek")) {
                    $failures.push(format!("keyGen {} tcId={} ek mismatch", $label, t["tcId"]));
                }
                if dk.to_expanded_bytes().as_slice() != hex_decode(field(t, "dk")) {
                    $failures.push(format!("keyGen {} tcId={} dk mismatch", $label, t["tcId"]));
                }
            }
        }
        // encapsulation AFT
        for g in groups($ed, Some("encapsulation")) {
            if g["parameterSet"].as_str() != Some($label) {
                continue;
            }
            for t in g["tests"].as_array().unwrap() {
                counts[1] += 1;
                let mut ek_key = Key::<EncapsulationKey>::default();
                ek_key.copy_from_slice(&hex_decode(field(t, "ek")));
                let ek = EncapsulationKey::new(&ek_key)
                    .unwrap_or_else(|_| panic!("encap {} tcId={} ek refused", $label, t["tcId"]));
                let mut m = ml_kem::B32::default();
                m.copy_from_slice(&hex_decode(field(t, "m")));
                let (ct, k) = ek.encapsulate_deterministic(&m);
                if ct.as_slice() != hex_decode(field(t, "c")) {
                    $failures.push(format!("encap {} tcId={} c mismatch", $label, t["tcId"]));
                }
                if k.as_slice() != hex_decode(field(t, "k")) {
                    $failures.push(format!("encap {} tcId={} k mismatch", $label, t["tcId"]));
                }
            }
        }
        // decapsulation VAL
        for g in groups($ed, Some("decapsulation")) {
            if g["parameterSet"].as_str() != Some($label) {
                continue;
            }
            for t in g["tests"].as_array().unwrap() {
                counts[2] += 1;
                let mut dk_arr = ExpandedDecapsulationKey::default();
                dk_arr.copy_from_slice(&hex_decode(field(t, "dk")));
                let dk = DecapsulationKey::from_expanded_bytes(&dk_arr)
                    .unwrap_or_else(|_| panic!("decap {} tcId={} dk refused", $label, t["tcId"]));
                let mut ct = Ciphertext::default();
                ct.copy_from_slice(&hex_decode(field(t, "c")));
                let k = dk.decapsulate(&ct);
                if k.as_slice() != hex_decode(field(t, "k")) {
                    $failures.push(format!("decap {} tcId={} k mismatch", $label, t["tcId"]));
                }
                let unmodified = field(t, "reason") == "valid decapsulation";
                if t["testPassed"].as_bool() != Some(unmodified) {
                    $failures.push(format!(
                        "decap {} tcId={} testPassed/reason disagreement",
                        $label, t["tcId"]
                    ));
                }
            }
        }
        // encapsulationKeyCheck VAL
        for g in groups($ed, Some("encapsulationKeyCheck")) {
            if g["parameterSet"].as_str() != Some($label) {
                continue;
            }
            for t in g["tests"].as_array().unwrap() {
                counts[3] += 1;
                let mut ek_key = Key::<EncapsulationKey>::default();
                ek_key.copy_from_slice(&hex_decode(field(t, "ek")));
                let accepted = EncapsulationKey::new(&ek_key).is_ok();
                if accepted != t["testPassed"].as_bool().unwrap() {
                    $failures.push(format!(
                        "ekCheck {} tcId={} accepted={accepted}, file testPassed={}",
                        $label, t["tcId"], t["testPassed"]
                    ));
                }
            }
        }
        // decapsulationKeyCheck VAL
        for g in groups($ed, Some("decapsulationKeyCheck")) {
            if g["parameterSet"].as_str() != Some($label) {
                continue;
            }
            for t in g["tests"].as_array().unwrap() {
                counts[4] += 1;
                let mut dk_arr = ExpandedDecapsulationKey::default();
                dk_arr.copy_from_slice(&hex_decode(field(t, "dk")));
                let accepted = DecapsulationKey::from_expanded_bytes(&dk_arr).is_ok();
                if accepted != t["testPassed"].as_bool().unwrap() {
                    $failures.push(format!(
                        "dkCheck {} tcId={} accepted={accepted}, file testPassed={}",
                        $label, t["tcId"], t["testPassed"]
                    ));
                }
            }
        }
        counts
    }};
}

fn run_all() -> ([u32; 5], Vec<String>) {
    let kg = load(KEYGEN_FILE);
    let ed = load(ENCAPDECAP_FILE);
    let mut failures: Vec<String> = Vec::new();
    let mut total = [0u32; 5];
    let c = run_set!(ml_kem::ml_kem_512, &kg, &ed, "ML-KEM-512", failures);
    for (i, n) in c.iter().enumerate() {
        total[i] += n;
    }
    let c = run_set!(ml_kem::ml_kem_768, &kg, &ed, "ML-KEM-768", failures);
    for (i, n) in c.iter().enumerate() {
        total[i] += n;
    }
    let c = run_set!(ml_kem::ml_kem_1024, &kg, &ed, "ML-KEM-1024", failures);
    for (i, n) in c.iter().enumerate() {
        total[i] += n;
    }
    (total, failures)
}

#[test]
fn acvp_mlkem_known_answers() {
    let (counts, failures) = run_all();
    // Exact case counts, stated before the run from the vector
    // census: a truncated or substituted vector file fails here
    // rather than passing on fewer vectors.
    assert_eq!(
        counts,
        [75, 75, 30, 30, 30],
        "ACVP case counts [keyGen, encap, decap, ekCheck, dkCheck]"
    );
    assert!(
        failures.is_empty(),
        "ACVP mismatches ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn acvp_harness_detects_corruption() {
    use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
    let kg = load(KEYGEN_FILE);
    let case = groups(&kg, None)
        .into_iter()
        .find(|g| g["parameterSet"].as_str() == Some("ML-KEM-768"))
        .and_then(|g| g["tests"].as_array().unwrap().first().cloned())
        .expect("ML-KEM-768 keyGen case");
    let mut seed = Seed::default();
    let mut sd = hex_decode(field(&case, "d"));
    sd.extend_from_slice(&hex_decode(field(&case, "z")));
    seed.copy_from_slice(&sd);
    let dk = DecapsulationKey::from_seed(seed);
    let derived_ek = dk.encapsulation_key().to_bytes();
    // Control 1: the unmodified expectation matches.
    assert_eq!(derived_ek.as_slice(), hex_decode(field(&case, "ek")));
    // Control 2: a one-byte corruption of the expectation must NOT
    // match — the comparison can bite.
    let mut corrupted = hex_decode(field(&case, "ek"));
    corrupted[0] ^= 0x01;
    assert_ne!(derived_ek.as_slice(), corrupted);
    // Control 3: a one-byte corruption of the seed must change the
    // derived key — the derivation is really being exercised.
    let mut bad_seed = Seed::default();
    let mut sd2 = hex_decode(field(&case, "d"));
    sd2[0] ^= 0x01;
    sd2.extend_from_slice(&hex_decode(field(&case, "z")));
    bad_seed.copy_from_slice(&sd2);
    let dk2 = DecapsulationKey::from_seed(bad_seed);
    assert_ne!(
        dk2.encapsulation_key().to_bytes().as_slice(),
        hex_decode(field(&case, "ek"))
    );
    // Keep the EncapsulationKey import load-bearing in this control:
    // the case's ek must import cleanly.
    let mut ek_key = Key::<EncapsulationKey>::default();
    ek_key.copy_from_slice(&hex_decode(field(&case, "ek")));
    assert!(EncapsulationKey::new(&ek_key).is_ok());
}
