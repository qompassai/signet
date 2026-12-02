//! Signet attestations: `signetatt/1` (determination §4.6).
//!
//! An attestation is a holder-signed object binding, in one signed
//! transcript: the artefact's content SHA-256, a context string (e.g.
//! `bloch-promote:<candidate-id>`), the principal's cert key-id, a
//! validity window, and the `decide()` verdict id that authorised the
//! act. Verification recomputes the hash over the bytes actually
//! presented and checks signature, window, and context — substitution
//! fails on the hash, replay across contexts fails on the context,
//! replay across time fails on the window (adversary T4).
//!
//! Suite W1 signs with Ed25519 under a valid `signetcert/1`. This is
//! the object that replaces bloch's "git identity + OS user"
//! attestation line with a cryptographic principal.

#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Verifier};
use signet_cert::{Cert, HolderKey};
use signet_format::{
    MAGIC_ATTEST, Refusal, RefusalCode, Result, Suite, check_text, strip_magic, text_from_field,
    u64_bytes, u64_from_field,
};

/// Attestation field tags. The signature field is last and signs the
/// canonical encoding of every preceding byte (magic included).
mod tag {
    pub const SUITE: u8 = 1;
    pub const CONTENT_SHA256: u8 = 2;
    pub const CONTEXT: u8 = 3;
    pub const KEY_ID: u8 = 4;
    pub const ISSUED_AT: u8 = 5;
    pub const EXPIRES_AT: u8 = 6;
    pub const DECIDE_VERDICT_ID: u8 = 7;
    pub const SIGNATURE: u8 = 8;
}

/// The inputs to an attestation. The content hash is computed by
/// [`Attestation::sign`] over the presented bytes — a caller cannot
/// attest a hash it invented.
#[derive(Debug, Clone)]
pub struct AttestationRequest {
    /// Context string binding the act, e.g. `bloch-promote:<id>`.
    pub context: String,
    /// Window start, unix seconds.
    pub issued_at: u64,
    /// Window end, unix seconds (must exceed `issued_at`).
    pub expires_at: u64,
    /// The `decide()` verdict id that authorised the act.
    pub decide_verdict_id: String,
}

/// A parsed, verified attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    content_sha256: [u8; 32],
    context: String,
    key_id: [u8; signet_cert::KEY_ID_BYTES],
    issued_at: u64,
    expires_at: u64,
    decide_verdict_id: String,
}

impl Attestation {
    /// The bound content hash.
    #[must_use]
    pub fn content_sha256(&self) -> &[u8; 32] {
        &self.content_sha256
    }

    /// The bound context string.
    #[must_use]
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The signing cert's key-id.
    #[must_use]
    pub fn key_id(&self) -> &[u8; signet_cert::KEY_ID_BYTES] {
        &self.key_id
    }

    /// The `decide()` verdict id recorded at signing time.
    #[must_use]
    pub fn decide_verdict_id(&self) -> &str {
        &self.decide_verdict_id
    }

    /// Sign an attestation over `content` with the holder key named by
    /// `cert`. The caller is responsible for having authorised the act
    /// (cert window/principal/class + `decide()`); this function binds
    /// the outcome into the signed object.
    ///
    /// # Errors
    /// `field_malformed` for bad context/verdict text or an empty or
    /// inverted window; `attestation_signature_invalid` if `cert` does
    /// not name `holder`'s key (the mirror of the check in `verify`).
    pub fn sign(
        holder: &HolderKey,
        cert: &Cert,
        content: &[u8],
        request: &AttestationRequest,
    ) -> Result<Vec<u8>> {
        check_text(&request.context, "attestation context")?;
        check_text(&request.decide_verdict_id, "attestation verdict id")?;
        if request.expires_at <= request.issued_at {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "attestation window",
            ));
        }
        if cert.key_id() != &holder.key_id() {
            return Err(Refusal::new(
                RefusalCode::AttestationSignatureInvalid,
                "cert does not name the signing holder",
            ));
        }
        let content_sha256 = signet_format::sha256(content);
        let mut object = Vec::new();
        object.extend_from_slice(MAGIC_ATTEST);
        signet_format::write_field(&mut object, tag::SUITE, &[Suite::W1.to_byte()])?;
        signet_format::write_field(&mut object, tag::CONTENT_SHA256, &content_sha256)?;
        signet_format::write_field(&mut object, tag::CONTEXT, request.context.as_bytes())?;
        signet_format::write_field(&mut object, tag::KEY_ID, cert.key_id())?;
        signet_format::write_field(&mut object, tag::ISSUED_AT, &u64_bytes(request.issued_at))?;
        signet_format::write_field(&mut object, tag::EXPIRES_AT, &u64_bytes(request.expires_at))?;
        signet_format::write_field(
            &mut object,
            tag::DECIDE_VERDICT_ID,
            request.decide_verdict_id.as_bytes(),
        )?;
        let signature = holder.sign(&object);
        signet_format::write_field(&mut object, tag::SIGNATURE, &signature.to_bytes())?;
        Ok(object)
    }

    /// Verify an attestation end to end: the cert chain (signature,
    /// window, principal — via `cert`), then the attestation's own
    /// signature under the cert's holder key, then hash, context, and
    /// window against the presented bytes and the act being performed.
    /// Checks run in that order; each failure is named.
    ///
    /// # Errors
    /// Cert refusals from `cert` checks; `attestation_signature_invalid`
    /// for a forged or tampered attestation;
    /// `attestation_hash_mismatch` if `presented_content` differs from
    /// the attested bytes; `attestation_context_mismatch` for replay
    /// into another context; `attestation_not_yet_valid` /
    /// `attestation_expired` for the window.
    pub fn verify(
        object: &[u8],
        cert: &Cert,
        presented_content: &[u8],
        expected_context: &str,
        now_unix_secs: u64,
    ) -> Result<Self> {
        let attestation = Self::parse(object)?;
        if attestation.key_id != *cert.key_id() {
            return Err(Refusal::new(
                RefusalCode::AttestationSignatureInvalid,
                "attestation key id not the cert's",
            ));
        }
        let signed_end = signed_region_end(object)?;
        let signature = signature_of(object)?;
        cert.holder()
            .verify(&object[..signed_end], &signature)
            .map_err(|_| {
                Refusal::new(
                    RefusalCode::AttestationSignatureInvalid,
                    "attestation signature",
                )
            })?;
        if signet_format::sha256(presented_content) != attestation.content_sha256 {
            return Err(Refusal::new(
                RefusalCode::AttestationHashMismatch,
                "attested content",
            ));
        }
        if attestation.context != expected_context {
            return Err(Refusal::new(
                RefusalCode::AttestationContextMismatch,
                "attested context",
            ));
        }
        if now_unix_secs < attestation.issued_at {
            return Err(Refusal::new(
                RefusalCode::AttestationNotYetValid,
                "attestation window",
            ));
        }
        if now_unix_secs >= attestation.expires_at {
            return Err(Refusal::new(
                RefusalCode::AttestationExpired,
                "attestation window",
            ));
        }
        Ok(attestation)
    }

    fn parse(object: &[u8]) -> Result<Self> {
        let region = strip_magic(object, MAGIC_ATTEST)?;
        let mut reader = signet_format::Reader::new(region)?;
        let mut content_sha256 = None;
        let mut context = None;
        let mut key_id = None;
        let mut issued_at = None;
        let mut expires_at = None;
        let mut verdict = None;
        while let Some((field_tag, value)) = reader.field()? {
            match field_tag {
                tag::SUITE => {
                    if value.len() != 1 {
                        return Err(Refusal::new(
                            RefusalCode::FieldMalformed,
                            "attestation suite",
                        ));
                    }
                    let _suite = Suite::from_byte(value[0], Suite::W1)?;
                }
                tag::CONTENT_SHA256 => {
                    content_sha256 = Some(<[u8; 32]>::try_from(value).map_err(|_| {
                        Refusal::new(RefusalCode::FieldMalformed, "attestation hash")
                    })?);
                }
                tag::CONTEXT => {
                    context = Some(text_from_field(value, "attestation context")?.to_string());
                }
                tag::KEY_ID => {
                    key_id = Some(<[u8; signet_cert::KEY_ID_BYTES]>::try_from(value).map_err(
                        |_| Refusal::new(RefusalCode::FieldMalformed, "attestation key id"),
                    )?);
                }
                tag::ISSUED_AT => issued_at = Some(u64_from_field(value, "attestation issued")?),
                tag::EXPIRES_AT => {
                    expires_at = Some(u64_from_field(value, "attestation expires")?);
                }
                tag::DECIDE_VERDICT_ID => {
                    verdict = Some(text_from_field(value, "attestation verdict id")?.to_string());
                }
                tag::SIGNATURE => {}
                _ => return Err(Refusal::new(RefusalCode::FieldUnknown, "attestation field")),
            }
        }
        reader.finish()?;
        let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
        Ok(Self {
            content_sha256: content_sha256.ok_or_else(|| missing("attestation hash"))?,
            context: context.ok_or_else(|| missing("attestation context"))?,
            key_id: key_id.ok_or_else(|| missing("attestation key id"))?,
            issued_at: issued_at.ok_or_else(|| missing("attestation issued"))?,
            expires_at: expires_at.ok_or_else(|| missing("attestation expires"))?,
            decide_verdict_id: verdict.ok_or_else(|| missing("attestation verdict"))?,
        })
    }
}

/// The byte offset where the signed region ends (start of the
/// signature field), found by walking the framing.
fn signed_region_end(object: &[u8]) -> Result<usize> {
    let region = strip_magic(object, MAGIC_ATTEST)?;
    let mut reader = signet_format::Reader::new(region)?;
    let mut consumed = 0_usize;
    while let Some((field_tag, value)) = reader.field()? {
        if field_tag == tag::SIGNATURE {
            return Ok(MAGIC_ATTEST.len() + consumed);
        }
        consumed += 5 + value.len();
    }
    Err(Refusal::new(
        RefusalCode::FieldMissing,
        "attestation signature",
    ))
}

fn signature_of(object: &[u8]) -> Result<Signature> {
    let region = strip_magic(object, MAGIC_ATTEST)?;
    let mut reader = signet_format::Reader::new(region)?;
    while let Some((field_tag, value)) = reader.field()? {
        if field_tag == tag::SIGNATURE {
            let bytes: [u8; 64] = value
                .try_into()
                .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "attestation signature"))?;
            return Ok(Signature::from_bytes(&bytes));
        }
    }
    Err(Refusal::new(
        RefusalCode::FieldMissing,
        "attestation signature",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_cert::{CERT_LIFETIME_DEFAULT_SECS, CaKeypair, CertRequest};

    const NOW: u64 = 1_796_000_000;
    const CANDIDATE: &[u8] = b"candidate bytes under review";
    const CONTEXT: &str = "bloch-promote:candidate-42";

    struct Fixture {
        ca: CaKeypair,
        holder: HolderKey,
        cert: Cert,
        attestation: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let ca = CaKeypair::generate();
        let holder = HolderKey::generate();
        let cert_bytes = Cert::issue(
            &ca,
            &CertRequest {
                principal: "bloch-promoter".to_string(),
                holder: holder.verifying_key(),
                not_before: NOW,
                not_after: NOW + CERT_LIFETIME_DEFAULT_SECS,
                act_classes: vec!["promote".to_string()],
            },
        )
        .expect("issue cert");
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify cert");
        let attestation = Attestation::sign(
            &holder,
            &cert,
            CANDIDATE,
            &AttestationRequest {
                context: CONTEXT.to_string(),
                issued_at: NOW,
                expires_at: NOW + 3600,
                decide_verdict_id: "verdict-1".to_string(),
            },
        )
        .expect("sign attestation");
        Fixture {
            ca,
            holder,
            cert,
            attestation,
        }
    }

    #[test]
    fn propose_promote_round_trip_verifies() {
        // The Phase-1 positive control: cert authorises, attestation
        // binds the candidate bytes, verification passes offline.
        let fx = fixture();
        fx.cert
            .authorize(NOW + 10, "bloch-promoter", "promote")
            .expect("authorised");
        let attestation =
            Attestation::verify(&fx.attestation, &fx.cert, CANDIDATE, CONTEXT, NOW + 10)
                .expect("attestation verifies");
        assert_eq!(attestation.context(), CONTEXT);
        assert_eq!(attestation.decide_verdict_id(), "verdict-1");
        assert_eq!(attestation.key_id(), fx.cert.key_id());
        let _ = fx.ca;
        let _ = &fx.holder;
    }

    #[test]
    fn substituted_candidate_fails_on_hash() {
        // Adversary T4: bytes swapped between review and promote.
        let fx = fixture();
        let err = Attestation::verify(
            &fx.attestation,
            &fx.cert,
            b"swapped bytes",
            CONTEXT,
            NOW + 10,
        )
        .expect_err("substitution refused");
        assert_eq!(err.code, RefusalCode::AttestationHashMismatch);
    }

    #[test]
    fn replay_into_another_context_fails() {
        let fx = fixture();
        let err = Attestation::verify(
            &fx.attestation,
            &fx.cert,
            CANDIDATE,
            "bloch-promote:candidate-99",
            NOW + 10,
        )
        .expect_err("context replay refused");
        assert_eq!(err.code, RefusalCode::AttestationContextMismatch);
    }

    #[test]
    fn expired_attestation_fails() {
        let fx = fixture();
        let err = Attestation::verify(&fx.attestation, &fx.cert, CANDIDATE, CONTEXT, NOW + 3600)
            .expect_err("expired attestation refused");
        assert_eq!(err.code, RefusalCode::AttestationExpired);
    }

    #[test]
    fn tampered_attestation_fails_signature() {
        let fx = fixture();
        let mut tampered = fx.attestation.clone();
        let pos = tampered
            .windows(CONTEXT.len())
            .position(|w| w == CONTEXT.as_bytes())
            .expect("context present");
        tampered[pos] ^= 0x01;
        let err = Attestation::verify(&tampered, &fx.cert, CANDIDATE, CONTEXT, NOW + 10)
            .expect_err("tampered attestation refused");
        assert_eq!(err.code, RefusalCode::AttestationSignatureInvalid);
    }
}
