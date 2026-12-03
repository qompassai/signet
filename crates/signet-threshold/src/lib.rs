//! Signet threshold splitting: Shamir secret sharing over GF(2⁸),
//! consumed **only** through this wrapper (determination §4.3.3,
//! §4.7).
//!
//! The primitive is the vendored `sharks` 0.5.0 (see
//! `crates/sharks-vendored/VENDORED.md`), adopted under the estate
//! audit's verdict ADOPT-WITH-CONDITIONS
//! (`~/workspace/signet-20261202/SHARKS-AUDIT.md`). The audit's
//! conditions bind here, and this crate is where most of them are
//! enforced:
//!
//! - **C1** — the vendored copy carries the one-line coefficient fix
//!   for RUSTSEC-2024-0398; a pin test below asserts the vendored
//!   tree's hash, so the fix cannot silently revert.
//! - **C2** — one dealing per secret. This crate exposes exactly one
//!   dealing operation, [`split`]; it has no re-deal or re-share API.
//!   Callers deal a secret once, at its creation; replacing a dealing
//!   is a *rotation* to a new secret (the file layer's `rotate`),
//!   never a second dealing of the same bytes.
//! - **C3** — [`split`] refuses threshold < 2, threshold > share
//!   count, and empty secrets before the crate is called (closes
//!   audit F4/F8).
//! - **C4** — [`recover`] performs pre-recovery share hygiene: it
//!   rejects x = 0 shares (F2), duplicate x values (F3), mismatched
//!   share lengths, and below-threshold distinct counts, each by
//!   name, before `recover` in the crate is called.
//! - **C6** — dealing goes through `dealer()` (`thread_rng`, an
//!   OS-seeded CSPRNG) only. `dealer_rng` is never called here; the
//!   seeded-PRNG pattern from the crate's doc example must not be
//!   copied (tests in the vendored crate are the only exception, and
//!   they are upstream's).
//! - **C8** — the reconstructed secret is returned in a
//!   [`Zeroizing`] wrapper.
//!
//! C5 (shares exist only inside AEAD-wrapped stanzas; reconstruction
//! trusted only after successful unwrap) is enforced by the
//! consumers — `signet-file`'s key groups and `signetd` — because it
//! is a property of the envelope, not of the split. C7 (lockfile
//! pinning) is a workspace property, evidenced in the tranche record.
//!
//! F5 stands as the audit left it: plain Shamir authenticates
//! nothing, so a bit-flipped share that passes hygiene still
//! reconstructs to a wrong secret. That is precisely why C5 exists —
//! no caller in this family feeds [`recover`] a share that did not
//! come out of an authenticated stanza, and no caller trusts the
//! output until it verifies against the envelope's MAC.

#![forbid(unsafe_code)]

use sharks::{Share, Sharks};
use signet_format::{Refusal, RefusalCode, Result};
use zeroize::Zeroizing;

/// Largest secret this wrapper will split, in bytes. Signet splits
/// fixed-length keys (32-byte file keys, 32-byte CA backup keys);
/// the bound exists so a caller bug cannot turn a payload into a
/// "secret" and deal it into memory-resident shares.
pub const SECRET_BYTES_MAX: usize = 1 << 16; // 64 KiB
/// Largest share count: the dealer's x coordinates run 1..=255.
pub const SHARES_MAX: u8 = 255;

/// The vendored tree pin from `crates/sharks-vendored/VENDORED.md`:
/// sha256 over the per-file digest lines of the vendored `src/`.
/// Asserted by a test in this crate; a deliberate change to the
/// vendored copy updates the pin in the same commit.
pub const VENDORED_TREE_PIN: &str =
    "87ae0b1a17c86d7f1002fb0a90f4f93965ff646309def934a4b7347b1c6f8ccf";

/// Validate threshold parameters at signet's layer (C3), before the
/// crate is touched.
///
/// # Errors
/// `threshold_invalid` for threshold < 2 or threshold > share count.
pub fn check_threshold(threshold: u8, share_count: u8) -> Result<()> {
    if threshold < 2 || share_count < threshold {
        return Err(Refusal::new(
            RefusalCode::ThresholdInvalid,
            "threshold parameters",
        ));
    }
    Ok(())
}

/// Deal `secret` into `share_count` shares, any `threshold` of which
/// reconstruct it. Each share is the crate's serialisation
/// `[x ‖ y…]` (secret length + 1 bytes).
///
/// This is the family's only dealing operation (C2): deal once, at
/// the secret's creation.
///
/// # Errors
/// `threshold_invalid` (C3); `field_malformed` for an empty secret;
/// `input_too_large` beyond [`SECRET_BYTES_MAX`].
pub fn split(secret: &[u8], threshold: u8, share_count: u8) -> Result<Vec<Vec<u8>>> {
    check_threshold(threshold, share_count)?;
    if secret.is_empty() {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "empty secret"));
    }
    if secret.len() > SECRET_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "split secret"));
    }
    let dealer = Sharks(threshold);
    // C6: dealer() only — thread_rng, OS-seeded.
    let shares = dealer
        .dealer(secret)
        .take(share_count as usize)
        .map(|share| Vec::from(&share))
        .collect::<Vec<_>>();
    // The dealer is inexhaustible over x in 1..=255 and the count
    // was validated ≤ 255 above, so this cannot disagree; a plain
    // return keeps split() panic-free by construction.
    if shares.len() != share_count as usize {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "dealer count"));
    }
    Ok(shares)
}

/// The x coordinate of a serialised share (its first byte).
///
/// # Errors
/// `share_length_mismatch` for a share shorter than 2 bytes.
pub fn share_x(share: &[u8]) -> Result<u8> {
    if share.len() < 2 {
        return Err(Refusal::new(
            RefusalCode::ShareLengthMismatch,
            "share too short",
        ));
    }
    Ok(share[0])
}

/// Reconstruct a secret from serialised shares, with the full C4
/// hygiene battery applied first. The output is [`Zeroizing`] (C8).
///
/// # Errors
/// `threshold_invalid` for threshold < 2; `share_x_zero`,
/// `share_duplicate_x`, `share_length_mismatch`, and
/// `shares_below_threshold` from the hygiene battery, each naming
/// the exact defect the audit demonstrated against the raw crate.
pub fn recover(shares: &[&[u8]], threshold: u8) -> Result<Zeroizing<Vec<u8>>> {
    if threshold < 2 {
        return Err(Refusal::new(
            RefusalCode::ThresholdInvalid,
            "recover threshold",
        ));
    }
    if shares.is_empty() {
        return Err(Refusal::new(
            RefusalCode::SharesBelowThreshold,
            "no shares presented",
        ));
    }
    let expected_len = shares[0].len();
    let mut seen_x = [false; 256];
    let mut distinct = 0_usize;
    for share in shares {
        if share.len() < 2 || share.len() != expected_len {
            return Err(Refusal::new(
                RefusalCode::ShareLengthMismatch,
                "share length",
            ));
        }
        let x = share[0];
        if x == 0 {
            return Err(Refusal::new(RefusalCode::ShareXZero, "share x coordinate"));
        }
        if seen_x[x as usize] {
            return Err(Refusal::new(
                RefusalCode::ShareDuplicateX,
                "share x coordinate",
            ));
        }
        seen_x[x as usize] = true;
        distinct += 1;
    }
    if distinct < threshold as usize {
        return Err(Refusal::new(
            RefusalCode::SharesBelowThreshold,
            "distinct share count",
        ));
    }
    let parsed = shares
        .iter()
        .map(|bytes| {
            Share::try_from(*bytes)
                .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "share encoding"))
        })
        .collect::<Result<Vec<_>>>()?;
    let secret = Sharks(threshold)
        .recover(parsed.iter())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "share recovery"))?;
    Ok(Zeroizing::new(secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn round_trip_two_of_three() {
        let shares = split(SECRET, 2, 3).expect("split");
        assert_eq!(shares.len(), 3);
        for pair in [[0_usize, 1], [0, 2], [1, 2]] {
            let refs: Vec<&[u8]> = pair.iter().map(|&i| shares[i].as_slice()).collect();
            let back = recover(&refs, 2).expect("recover");
            assert_eq!(back.as_slice(), SECRET.as_slice());
        }
    }

    #[test]
    fn round_trip_three_of_five() {
        let shares = split(SECRET, 3, 5).expect("split");
        let refs: Vec<&[u8]> = [0_usize, 2, 4]
            .iter()
            .map(|&i| shares[i].as_slice())
            .collect();
        let back = recover(&refs, 3).expect("recover");
        assert_eq!(back.as_slice(), SECRET.as_slice());
    }

    #[test]
    fn dealing_is_fresh_each_time() {
        // C6 evidence: the CSPRNG dealer does not repeat a dealing.
        let first = split(SECRET, 2, 3).expect("split 1");
        let second = split(SECRET, 2, 3).expect("split 2");
        assert_ne!(first, second);
    }

    #[test]
    fn threshold_zero_and_one_are_refused() {
        // Audit F4: under the raw crate, Sharks(0)/Sharks(1) deal
        // shares that literally are the secret. Signet refuses.
        for threshold in [0_u8, 1] {
            let err = split(SECRET, threshold, 3).expect_err("degenerate threshold refused");
            assert_eq!(err.code, RefusalCode::ThresholdInvalid);
            let shares = split(SECRET, 2, 3).expect("split");
            let refs: Vec<&[u8]> = shares.iter().map(Vec::as_slice).collect();
            let err = recover(&refs, threshold).expect_err("degenerate recover refused");
            assert_eq!(err.code, RefusalCode::ThresholdInvalid);
        }
    }

    #[test]
    fn threshold_above_count_and_empty_secret_are_refused() {
        let err = split(SECRET, 3, 2).expect_err("threshold over count refused");
        assert_eq!(err.code, RefusalCode::ThresholdInvalid);
        let err = split(&[], 2, 3).expect_err("empty secret refused");
        assert_eq!(err.code, RefusalCode::FieldMalformed);
    }

    #[test]
    fn x_zero_share_is_refused() {
        // Audit F2: against the raw crate this share dictates the
        // reconstruction (recover returns its y). Here it refuses.
        let shares = split(SECRET, 2, 3).expect("split");
        let mut forged = shares[0].clone();
        forged[0] = 0;
        let refs: Vec<&[u8]> = vec![forged.as_slice(), shares[1].as_slice()];
        let err = recover(&refs, 2).expect_err("x=0 share refused");
        assert_eq!(err.code, RefusalCode::ShareXZero);
    }

    #[test]
    fn duplicate_x_is_refused() {
        // Audit F3: (1, 2, 2) at t=2 silently corrupted under the raw
        // crate. Here the duplicate refuses before interpolation.
        let shares = split(SECRET, 2, 3).expect("split");
        let refs: Vec<&[u8]> = vec![
            shares[0].as_slice(),
            shares[1].as_slice(),
            shares[1].as_slice(),
        ];
        let err = recover(&refs, 2).expect_err("duplicate x refused");
        assert_eq!(err.code, RefusalCode::ShareDuplicateX);
    }

    #[test]
    fn below_threshold_is_refused() {
        let shares = split(SECRET, 3, 5).expect("split");
        let refs: Vec<&[u8]> = vec![shares[0].as_slice(), shares[1].as_slice()];
        let err = recover(&refs, 3).expect_err("below threshold refused");
        assert_eq!(err.code, RefusalCode::SharesBelowThreshold);
    }

    #[test]
    fn length_mismatch_is_refused() {
        let shares = split(SECRET, 2, 3).expect("split");
        let mut short = shares[0].clone();
        short.truncate(10);
        let refs: Vec<&[u8]> = vec![short.as_slice(), shares[1].as_slice()];
        let err = recover(&refs, 2).expect_err("length mismatch refused");
        assert_eq!(err.code, RefusalCode::ShareLengthMismatch);
    }

    #[test]
    fn bit_flipped_share_is_the_f5_property_c5_compensates() {
        // Audit F5, by design: plain Shamir authenticates nothing, so
        // a flipped share that passes hygiene reconstructs wrong.
        // This test pins the property so the C5 compensation at the
        // envelope layer is never mistaken for redundancy.
        let shares = split(SECRET, 2, 3).expect("split");
        let mut flipped = shares[0].clone();
        flipped[5] ^= 0x01;
        let refs: Vec<&[u8]> = vec![flipped.as_slice(), shares[1].as_slice()];
        let back = recover(&refs, 2).expect("hygiene passes; value is wrong by design");
        assert_ne!(back.as_slice(), SECRET.as_slice());
    }

    #[test]
    fn vendored_tree_matches_the_pin() {
        // C1's guard: the vendored sharks this crate builds against
        // must hash to the pin recorded in VENDORED.md. A silent
        // revert of the one-line fix (or any other drift) fails here.
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let mut lines = String::new();
        for name in ["field.rs", "lib.rs", "math.rs", "share.rs"] {
            let path = format!("{manifest_dir}/../sharks-vendored/src/{name}");
            let bytes = std::fs::read(&path).expect("vendored source readable");
            let digest = signet_format::sha256(&bytes);
            let digest_hex = signet_format::hex_encode(&digest);
            lines.push_str(&digest_hex);
            lines.push_str("  src/");
            lines.push_str(name);
            lines.push('\n');
        }
        let tree = signet_format::sha256(lines.as_bytes());
        assert_eq!(signet_format::hex_encode(&tree), VENDORED_TREE_PIN);
    }
}
