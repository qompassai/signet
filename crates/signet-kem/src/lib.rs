//! Signet recipient wrap/unwrap: the suite W1 hybrid KEM combiner.
//!
//! Design of record: DETERMINATION.md §4.2. A recipient is a hybrid
//! public key — X25519 (RFC 7748) **and** ML-KEM-768 (FIPS 203) — and
//! wrapping runs both key establishments independently, combining the
//! shared secrets with HKDF-SHA-256 (RFC 5869) over
//! `ss_x25519 ‖ ss_mlkem`, with the full recipient stanza transcript as
//! `info`. The wrap key is therefore secure if **either** component
//! holds, and any tampering with the stanza changes the transcript and
//! destroys the wrap key. The combined key seals the file key under
//! ChaCha20-Poly1305 (`RFC 8439`).
//!
//! Every primitive is an audited `RustCrypto` crate (determination §0,
//! §4.7). This crate contains combiner and framing logic only — no
//! field arithmetic, no hand-rolled primitive of any kind.

#![forbid(unsafe_code)]

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use signet_format::{Refusal, RefusalCode, Result, Suite};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

/// Length of the wrapped secret this crate handles: a 256-bit file key.
pub const FILE_KEY_BYTES: usize = 32;
/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const MLKEM_EK_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const MLKEM_CT_BYTES: usize = 1088;
/// X25519 public key length (RFC 7748).
pub const X25519_PK_BYTES: usize = 32;

/// Stanza field tags (signet-format framing). Order is fixed.
mod tag {
    pub const SUITE: u8 = 1;
    pub const X25519_EPHEMERAL: u8 = 2;
    pub const MLKEM_CIPHERTEXT: u8 = 3;
    pub const WRAP_NONCE: u8 = 4;
    pub const WRAPPED_KEY: u8 = 5;
}

/// A hybrid recipient public key: the object a sender wraps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPublic {
    x25519: [u8; X25519_PK_BYTES],
    mlkem_ek: Vec<u8>,
}

impl RecipientPublic {
    /// Build from raw halves (e.g. decoded from a stored public key).
    ///
    /// # Errors
    /// `field_malformed` if either half has the wrong length.
    pub fn from_bytes(x25519_bytes: &[u8], mlkem_ek_bytes: &[u8]) -> Result<Self> {
        let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
        let x25519: [u8; X25519_PK_BYTES] = x25519_bytes
            .try_into()
            .map_err(|_| malformed("x25519 public length"))?;
        if mlkem_ek_bytes.len() != MLKEM_EK_BYTES {
            return Err(malformed("ml-kem encapsulation key length"));
        }
        Ok(Self {
            x25519,
            mlkem_ek: mlkem_ek_bytes.to_vec(),
        })
    }

    /// The X25519 half of the public key.
    #[must_use]
    pub fn x25519_bytes(&self) -> &[u8; X25519_PK_BYTES] {
        &self.x25519
    }

    /// The ML-KEM-768 encapsulation key bytes.
    #[must_use]
    pub fn mlkem_ek_bytes(&self) -> &[u8] {
        &self.mlkem_ek
    }
}

/// A hybrid recipient keypair. The secret halves never leave this type
/// except as the serialised seed/key bytes the owner explicitly exports
/// for storage; in the daemon design (determination §4.4) this type
/// lives inside `signetd` only.
pub struct RecipientKeypair {
    x25519_secret: X25519Secret,
    mlkem_dk: ml_kem::DecapsulationKey768,
    public: RecipientPublic,
}

impl RecipientKeypair {
    /// Generate a fresh keypair from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed_bytes = Zeroizing::new([0_u8; 64]);
        OsRng.fill_bytes(seed_bytes.as_mut());
        let mut seed = ml_kem::Seed::default();
        seed.copy_from_slice(seed_bytes.as_ref());
        let mlkem_dk = ml_kem::DecapsulationKey768::from_seed(seed);
        let x25519_secret = X25519Secret::random_from_rng(OsRng);
        Self::from_parts(x25519_secret, mlkem_dk)
    }

    /// Rebuild a keypair from its stored halves: the 32-byte X25519
    /// secret and the 64-byte ML-KEM seed.
    ///
    /// # Errors
    /// `field_malformed` if either half has the wrong length.
    pub fn from_stored(x25519_secret_bytes: &[u8], mlkem_seed_bytes: &[u8]) -> Result<Self> {
        let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
        let x_bytes: [u8; 32] = x25519_secret_bytes
            .try_into()
            .map_err(|_| malformed("x25519 secret length"))?;
        let mut seed = ml_kem::Seed::default();
        if mlkem_seed_bytes.len() != seed.len() {
            return Err(malformed("ml-kem seed length"));
        }
        seed.copy_from_slice(mlkem_seed_bytes);
        let mlkem_dk = ml_kem::DecapsulationKey768::from_seed(seed);
        Ok(Self::from_parts(X25519Secret::from(x_bytes), mlkem_dk))
    }

    fn from_parts(x25519_secret: X25519Secret, mlkem_dk: ml_kem::DecapsulationKey768) -> Self {
        use ml_kem::KeyExport;
        let x25519_public = X25519Public::from(&x25519_secret);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
        let public = RecipientPublic {
            x25519: *x25519_public.as_bytes(),
            mlkem_ek: ek_bytes.as_slice().to_vec(),
        };
        Self {
            x25519_secret,
            mlkem_dk,
            public,
        }
    }

    /// The public half, for senders.
    #[must_use]
    pub fn public(&self) -> &RecipientPublic {
        &self.public
    }

    /// The X25519 secret bytes, for owner-controlled storage.
    #[must_use]
    pub fn x25519_secret_bytes(&self) -> [u8; 32] {
        self.x25519_secret.to_bytes()
    }

    /// The ML-KEM seed bytes, for owner-controlled storage. The
    /// decapsulation key is always seed-derived in this family, so the
    /// seed is the complete secret.
    ///
    /// # Panics
    /// Never in practice: every keypair here is seed-derived, so
    /// `to_seed` always returns `Some`. The assertion guards the
    /// invariant rather than handling foreign input.
    #[must_use]
    pub fn mlkem_seed_bytes(&self) -> [u8; 64] {
        let seed = self.mlkem_dk.to_seed();
        assert!(seed.is_some(), "signet keypairs are always seed-derived");
        let seed = seed.unwrap_or_default();
        let mut out = [0_u8; 64];
        out.copy_from_slice(seed.as_slice());
        out
    }
}

/// The stanza transcript: every byte that identifies this wrap. It is
/// the HKDF `info` input, so changing any stanza field — or wrapping to
/// a different recipient — yields a different wrap key.
fn transcript(
    suite: Suite,
    recipient: &RecipientPublic,
    ephemeral_public: &[u8; X25519_PK_BYTES],
    mlkem_ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + MLKEM_EK_BYTES + 32 + MLKEM_CT_BYTES);
    out.push(suite.to_byte());
    out.extend_from_slice(recipient.x25519_bytes());
    out.extend_from_slice(recipient.mlkem_ek_bytes());
    out.extend_from_slice(ephemeral_public);
    out.extend_from_slice(mlkem_ciphertext);
    out
}

/// Combine the two shared secrets into the 32-byte wrap key.
fn combine(
    ss_x25519: &[u8],
    ss_mlkem: &[u8],
    transcript: &[u8],
) -> Zeroizing<[u8; FILE_KEY_BYTES]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_x25519.len() + ss_mlkem.len()));
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);
    let hkdf = Hkdf::<Sha256>::new(None, ikm.as_slice());
    let mut wrap_key = Zeroizing::new([0_u8; FILE_KEY_BYTES]);
    // HKDF expand over 32 bytes with a fixed info cannot fail: the
    // length is far below the RFC 5869 maximum.
    let expanded = hkdf.expand(transcript, wrap_key.as_mut());
    assert!(expanded.is_ok(), "HKDF expand of 32 bytes is infallible");
    wrap_key
}

/// Wrap a 32-byte file key to `recipient`, producing one stanza in
/// signet-format framing. Randomness comes from the OS CSPRNG.
///
/// # Errors
/// `field_malformed` if the recipient's ML-KEM key fails validation.
pub fn wrap(file_key: &[u8; FILE_KEY_BYTES], recipient: &RecipientPublic) -> Result<Vec<u8>> {
    // Classical half: ephemeral X25519 against the recipient's key.
    let ephemeral_secret = X25519Secret::random_from_rng(OsRng);
    let ephemeral_public = X25519Public::from(&ephemeral_secret);
    let recipient_x = X25519Public::from(*recipient.x25519_bytes());
    let shared_x = ephemeral_secret.diffie_hellman(&recipient_x);

    // PQ half: ML-KEM-768 encapsulation with a random message (the
    // deterministic entry point driven by our own CSPRNG draw, so the
    // randomness source is the same OS RNG as everything else here).
    let mut ek_key = ml_kem::Key::<ml_kem::EncapsulationKey768>::default();
    ek_key.copy_from_slice(recipient.mlkem_ek_bytes());
    let encapsulation_key = ml_kem::EncapsulationKey768::new(&ek_key)
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "ml-kem encapsulation key"))?;
    let mut message = ml_kem::B32::default();
    OsRng.fill_bytes(message.as_mut());
    let (ciphertext, shared_ml) = encapsulation_key.encapsulate_deterministic(&message);

    let transcript = transcript(
        Suite::W1,
        recipient,
        ephemeral_public.as_bytes(),
        ciphertext.as_slice(),
    );
    let wrap_key = combine(shared_x.as_bytes(), shared_ml.as_slice(), &transcript);

    let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let wrapped = cipher
        .encrypt((&nonce).into(), file_key.as_slice())
        .map_err(|_| Refusal::new(RefusalCode::UnwrapFailed, "wrap seal"))?;

    let mut stanza = Vec::new();
    signet_format::write_field(&mut stanza, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(
        &mut stanza,
        tag::X25519_EPHEMERAL,
        ephemeral_public.as_bytes(),
    )?;
    signet_format::write_field(&mut stanza, tag::MLKEM_CIPHERTEXT, ciphertext.as_slice())?;
    signet_format::write_field(&mut stanza, tag::WRAP_NONCE, &nonce)?;
    signet_format::write_field(&mut stanza, tag::WRAPPED_KEY, &wrapped)?;
    Ok(stanza)
}

/// The parsed fields of one stanza.
struct StanzaFields<'a> {
    suite: Suite,
    ephemeral_public: [u8; X25519_PK_BYTES],
    mlkem_ciphertext: &'a [u8],
    wrap_nonce: [u8; 12],
    wrapped_key: &'a [u8],
}

fn parse_stanza(stanza: &[u8]) -> Result<StanzaFields<'_>> {
    let mut reader = signet_format::Reader::new(stanza)?;
    let mut suite = None;
    let mut ephemeral = None;
    let mut ciphertext = None;
    let mut nonce = None;
    let mut wrapped = None;
    while let Some((field_tag, value)) = reader.field()? {
        match field_tag {
            tag::SUITE => {
                if value.len() != 1 {
                    return Err(Refusal::new(RefusalCode::FieldMalformed, "suite field"));
                }
                suite = Some(Suite::from_byte(value[0], Suite::W1)?);
            }
            tag::X25519_EPHEMERAL => {
                ephemeral = Some(
                    <[u8; X25519_PK_BYTES]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "ephemeral"))?,
                );
            }
            tag::MLKEM_CIPHERTEXT => ciphertext = Some(value),
            tag::WRAP_NONCE => {
                nonce = Some(
                    <[u8; 12]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "wrap nonce"))?,
                );
            }
            tag::WRAPPED_KEY => wrapped = Some(value),
            _ => return Err(Refusal::new(RefusalCode::FieldUnknown, "stanza field")),
        }
    }
    reader.finish()?;
    let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
    Ok(StanzaFields {
        suite: suite.ok_or_else(|| missing("stanza suite"))?,
        ephemeral_public: ephemeral.ok_or_else(|| missing("stanza ephemeral"))?,
        mlkem_ciphertext: ciphertext.ok_or_else(|| missing("stanza ciphertext"))?,
        wrap_nonce: nonce.ok_or_else(|| missing("stanza nonce"))?,
        wrapped_key: wrapped.ok_or_else(|| missing("stanza wrapped key"))?,
    })
}

/// Open one stanza with this keypair, recovering the file key.
///
/// Downgrade is a refusal, never a fallback: a stanza naming a suite
/// below the W1 floor is refused before any key material is touched.
///
/// # Errors
/// `suite_refused` / `suite_unknown` for a non-W1 stanza;
/// `unwrap_failed` if the AEAD check fails — wrong recipient, tampered
/// stanza, or corrupted ciphertext all land here, because ML-KEM's
/// implicit rejection and the transcript binding make them
/// indistinguishable by design.
pub fn unwrap(
    stanza: &[u8],
    keypair: &RecipientKeypair,
) -> Result<Zeroizing<[u8; FILE_KEY_BYTES]>> {
    use ml_kem::Decapsulate;

    let fields = parse_stanza(stanza)?;
    if fields.mlkem_ciphertext.len() != MLKEM_CT_BYTES {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "ml-kem ciphertext length",
        ));
    }
    let ephemeral_public = X25519Public::from(fields.ephemeral_public);
    let shared_x = keypair.x25519_secret.diffie_hellman(&ephemeral_public);

    let mut ciphertext = ml_kem::Ciphertext::<ml_kem::MlKem768>::default();
    ciphertext.copy_from_slice(fields.mlkem_ciphertext);
    let shared_ml = keypair.mlkem_dk.decapsulate(&ciphertext);

    let transcript = transcript(
        fields.suite,
        keypair.public(),
        &fields.ephemeral_public,
        fields.mlkem_ciphertext,
    );
    let wrap_key = combine(shared_x.as_bytes(), shared_ml.as_slice(), &transcript);
    let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
    let opened = cipher
        .decrypt((&fields.wrap_nonce).into(), fields.wrapped_key)
        .map_err(|_| Refusal::new(RefusalCode::UnwrapFailed, "stanza open"))?;
    let file_key: [u8; FILE_KEY_BYTES] = opened
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::new(RefusalCode::UnwrapFailed, "file key length"))?;
    Ok(Zeroizing::new(file_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_format::hex_decode;

    fn sample_file_key() -> [u8; FILE_KEY_BYTES] {
        let mut key = [0_u8; FILE_KEY_BYTES];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap_or(0).wrapping_mul(7).wrapping_add(1);
        }
        key
    }

    #[test]
    fn wrap_unwrap_round_trips() {
        let keypair = RecipientKeypair::generate();
        let file_key = sample_file_key();
        let stanza = wrap(&file_key, keypair.public()).expect("wrap");
        let opened = unwrap(&stanza, &keypair).expect("unwrap");
        assert_eq!(opened.as_ref(), &file_key);
    }

    #[test]
    fn keypair_store_restore_round_trips() {
        let keypair = RecipientKeypair::generate();
        let restored = RecipientKeypair::from_stored(
            &keypair.x25519_secret_bytes(),
            &keypair.mlkem_seed_bytes(),
        )
        .expect("restore");
        assert_eq!(restored.public(), keypair.public());
        let file_key = sample_file_key();
        let stanza = wrap(&file_key, keypair.public()).expect("wrap");
        let opened = unwrap(&stanza, &restored).expect("unwrap with restored key");
        assert_eq!(opened.as_ref(), &file_key);
    }

    #[test]
    fn wrong_recipient_is_refused() {
        let keypair = RecipientKeypair::generate();
        let stranger = RecipientKeypair::generate();
        let stanza = wrap(&sample_file_key(), keypair.public()).expect("wrap");
        let err = unwrap(&stanza, &stranger).expect_err("stranger must not open");
        assert_eq!(err.code, RefusalCode::UnwrapFailed);
    }

    /// Flip one byte inside the stanza's ML-KEM ciphertext field.
    fn tamper_ciphertext(stanza: &[u8]) -> Vec<u8> {
        let mut out = stanza.to_vec();
        // Walk the framing to the ciphertext field (tag 3) and flip a
        // byte in the middle of its value.
        let mut offset = 0_usize;
        while offset + 5 <= out.len() {
            let field_tag = out[offset];
            let len = u32::from_le_bytes([
                out[offset + 1],
                out[offset + 2],
                out[offset + 3],
                out[offset + 4],
            ]) as usize;
            if field_tag == tag::MLKEM_CIPHERTEXT {
                out[offset + 5 + len / 2] ^= 0x01;
                return out;
            }
            offset += 5 + len;
        }
        panic!("ciphertext field not found in stanza");
    }

    #[test]
    fn tampered_ciphertext_is_refused() {
        let keypair = RecipientKeypair::generate();
        let stanza = wrap(&sample_file_key(), keypair.public()).expect("wrap");
        let tampered = tamper_ciphertext(&stanza);
        assert_ne!(tampered, stanza);
        let err = unwrap(&tampered, &keypair).expect_err("tampered stanza must not open");
        assert_eq!(err.code, RefusalCode::UnwrapFailed);
    }

    #[test]
    fn tampered_wrapped_key_is_refused() {
        let keypair = RecipientKeypair::generate();
        let stanza = wrap(&sample_file_key(), keypair.public()).expect("wrap");
        let mut tampered = stanza.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let err = unwrap(&tampered, &keypair).expect_err("tampered wrap must not open");
        assert_eq!(err.code, RefusalCode::UnwrapFailed);
    }

    /// Rewrite the stanza's suite byte (first field, value at offset 5).
    fn with_suite_byte(stanza: &[u8], suite: u8) -> Vec<u8> {
        let mut out = stanza.to_vec();
        assert_eq!(out[0], tag::SUITE, "first field is the suite");
        out[5] = suite;
        out
    }

    #[test]
    fn downgrade_to_null_suite_is_refused_by_name() {
        let keypair = RecipientKeypair::generate();
        let stanza = wrap(&sample_file_key(), keypair.public()).expect("wrap");
        let downgraded = with_suite_byte(&stanza, 0x00);
        let err = unwrap(&downgraded, &keypair).expect_err("downgrade must refuse");
        assert_eq!(err.code, RefusalCode::SuiteRefused);
    }

    #[test]
    fn unknown_suite_is_refused_by_name() {
        let keypair = RecipientKeypair::generate();
        let stanza = wrap(&sample_file_key(), keypair.public()).expect("wrap");
        let forged = with_suite_byte(&stanza, 0x7f);
        let err = unwrap(&forged, &keypair).expect_err("unknown suite must refuse");
        assert_eq!(err.code, RefusalCode::SuiteUnknown);
    }

    #[test]
    fn x25519_public_key_matches_rfc7748() {
        // RFC 7748 §6.1 Diffie-Hellman test vector, copied verbatim
        // from the RFC text.
        let alice_secret = hex_decode(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            32,
        )
        .expect("vector secret");
        let secret =
            X25519Secret::from(<[u8; 32]>::try_from(alice_secret.as_slice()).expect("len"));
        let public = X25519Public::from(&secret);
        assert_eq!(
            signet_format::hex_encode(public.as_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn x25519_shared_secret_matches_rfc7748() {
        // RFC 7748 §6.1: Alice's private x Bob's public = K.
        let alice_secret = hex_decode(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            32,
        )
        .expect("alice secret");
        let bob_public = hex_decode(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            32,
        )
        .expect("bob public");
        let secret =
            X25519Secret::from(<[u8; 32]>::try_from(alice_secret.as_slice()).expect("len"));
        let public = X25519Public::from(<[u8; 32]>::try_from(bob_public.as_slice()).expect("len"));
        let shared = secret.diffie_hellman(&public);
        assert_eq!(
            signet_format::hex_encode(shared.as_bytes()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        // RFC 5869 Appendix A, Test Case 1 (SHA-256).
        let ikm = [0x0b_u8; 22];
        let salt = hex_decode("000102030405060708090a0b0c", 13).expect("salt");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9", 10).expect("info");
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0_u8; 42];
        hkdf.expand(&info, &mut okm).expect("expand");
        assert_eq!(
            signet_format::hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a\
             2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );
    }

    #[test]
    fn mlkem_seed_derivation_is_deterministic() {
        // Positive control for the PQ half: the same 64-byte seed must
        // derive the same encapsulation key, and deterministic
        // encapsulation under a fixed message must reproduce.
        use ml_kem::{Decapsulate, KeyExport};
        let mut seed = ml_kem::Seed::default();
        seed.copy_from_slice(&[0x42_u8; 64]);
        let first = ml_kem::DecapsulationKey768::from_seed(seed);
        let mut seed_again = ml_kem::Seed::default();
        seed_again.copy_from_slice(&[0x42_u8; 64]);
        let second = ml_kem::DecapsulationKey768::from_seed(seed_again);
        assert_eq!(
            first.encapsulation_key().to_bytes().as_slice(),
            second.encapsulation_key().to_bytes().as_slice()
        );
        let mut message = ml_kem::B32::default();
        message.copy_from_slice(&[0x07_u8; 32]);
        let (ct1, ss1) = first
            .encapsulation_key()
            .encapsulate_deterministic(&message);
        let (ct2, ss2) = second
            .encapsulation_key()
            .encapsulate_deterministic(&message);
        assert_eq!(ct1.as_slice(), ct2.as_slice());
        assert_eq!(ss1.as_slice(), ss2.as_slice());
        // And the pair actually decapsulates.
        let recovered = first.decapsulate(&ct1);
        assert_eq!(recovered.as_slice(), ss1.as_slice());
    }
}
