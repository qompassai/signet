//! Signet principal certificates: `signetcert/1` (determination §4.4).
//!
//! One offline CA — an Ed25519 signing key (RFC 8032), generated
//! offline and stored only envelope-wrapped under an Owner passphrase
//! (scrypt-wrapped key stanza: the passphrase wraps a *key*, never acts
//! as a recipient, §2.1) — signs short-lived certs naming a principal
//! (e.g. `bloch-promoter`), the holder's public key, a validity window
//! (default 4 hours, hard cap 24), and permitted act classes.
//! Verification is offline against the CA public key; the cert is a
//! self-describing signed object, so no directory or network is
//! involved. Revocation is expiry.
//!
//! This crate is the component that closes the bloch principal gap
//! (requirement R1): a cert + the holder key it names is a
//! cryptographic principal, where the 2026-12-02 bloch hardening could
//! only attest git identity + OS user.

#![forbid(unsafe_code)]

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use signet_format::{
    MAGIC_CA_KEY, MAGIC_CERT, Refusal, RefusalCode, Result, Suite, check_text, strip_magic,
    text_from_field, u64_bytes, u64_from_field,
};
use zeroize::Zeroizing;

/// Default cert lifetime: 4 hours (determination §7 item 5, ruled
/// default in the determination's recommendation).
pub const CERT_LIFETIME_DEFAULT_SECS: u64 = 4 * 60 * 60;
/// Hard cap on cert lifetime: 24 hours. Issuance beyond this refuses.
pub const CERT_LIFETIME_MAX_SECS: u64 = 24 * 60 * 60;
/// Largest act-class set on one cert.
pub const ACT_CLASSES_MAX: usize = 16;
/// Key-id length: the first 16 bytes of SHA-256 over the holder's
/// public key — deterministic, log-friendly, collision-irrelevant at
/// estate scale.
pub const KEY_ID_BYTES: usize = 16;

/// scrypt parameters for the CA passphrase wrap. The parameters are
/// stored in the blob, so a future bump stays readable; these defaults
/// are the minting values (`log_n` = 15, `r` = 8, `p` = 1 ≈ 32 MiB, ~0.1 s
/// class on current hardware — an Owner-act cost, paid rarely).
pub const CA_SCRYPT_LOG_N: u8 = 15;
/// scrypt block size parameter.
pub const CA_SCRYPT_R: u32 = 8;
/// scrypt parallelisation parameter.
pub const CA_SCRYPT_P: u32 = 1;

/// Cert field tags. The signature field is last and signs the canonical
/// encoding of every preceding byte (magic included).
mod cert_tag {
    pub const SUITE: u8 = 1;
    pub const PRINCIPAL: u8 = 2;
    pub const HOLDER_PUBLIC: u8 = 3;
    pub const NOT_BEFORE: u8 = 4;
    pub const NOT_AFTER: u8 = 5;
    pub const ACT_CLASSES: u8 = 6;
    pub const KEY_ID: u8 = 7;
    pub const SIGNATURE: u8 = 8;
}

/// Wrapped-CA-key field tags.
mod ca_tag {
    pub const SUITE: u8 = 1;
    pub const SCRYPT_LOG_N: u8 = 2;
    pub const SCRYPT_R: u8 = 3;
    pub const SCRYPT_P: u8 = 4;
    pub const SALT: u8 = 5;
    pub const WRAP_NONCE: u8 = 6;
    pub const WRAPPED_SECRET: u8 = 7;
}

/// A holder keypair: an Ed25519 key whose public half a cert names.
/// In the daemon design the secret half lives inside `signetd` only
/// (§4.4); this type is its transport-neutral representation.
pub struct HolderKey {
    signing: SigningKey,
}

impl HolderKey {
    /// Generate a fresh holder key from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    /// Rebuild from the 32-byte secret (owner/daemon-controlled storage).
    #[must_use]
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    /// The 32-byte secret, for daemon-controlled storage.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The public half a cert names.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// The cert key-id derived from this holder's public key.
    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_BYTES] {
        key_id_for(&self.signing.verifying_key())
    }

    /// Sign a message with the holder key (attestations, §4.6).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }
}

/// Derive a cert key-id from a holder verifying key.
#[must_use]
pub fn key_id_for(verifying_key: &VerifyingKey) -> [u8; KEY_ID_BYTES] {
    let digest = signet_format::sha256(verifying_key.as_bytes());
    let mut out = [0_u8; KEY_ID_BYTES];
    out.copy_from_slice(&digest[..KEY_ID_BYTES]);
    out
}

/// The CA's public identity: all a verifier needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaPublic {
    verifying_key: VerifyingKey,
}

impl CaPublic {
    /// Build from the 32-byte Ed25519 public key.
    ///
    /// # Errors
    /// `field_malformed` if the bytes are not a valid Ed25519 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let verifying_key = VerifyingKey::from_bytes(bytes)
            .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "ca public key"))?;
        Ok(Self { verifying_key })
    }

    /// The raw public key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.verifying_key.as_bytes()
    }
}

/// A freshly generated CA: the signing key plus its public half. The
/// signing key exists in plaintext only in this transient value; the
/// persistent form is [`wrap_ca_key`]'s output.
pub struct CaKeypair {
    signing: SigningKey,
}

impl core::fmt::Debug for CaKeypair {
    /// Debug shows the key-id only — never key material.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CaKeypair")
            .field(
                "key_id",
                &signet_format::hex_encode(&key_id_for(&self.signing.verifying_key())),
            )
            .finish_non_exhaustive()
    }
}

impl CaKeypair {
    /// Generate the CA keypair. Per the custody model (§4.4) this is an
    /// Owner-present, offline act — the function is ordinary, the
    /// *ceremony* is the control.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    /// The CA's public half, for verifiers.
    #[must_use]
    pub fn public(&self) -> CaPublic {
        CaPublic {
            verifying_key: self.signing.verifying_key(),
        }
    }

    /// The CA secret bytes (transient; wrap before storage).
    fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }
}

/// Derive the CA wrap key from a passphrase via scrypt.
fn derive_wrap_key(
    passphrase: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = scrypt::Params::new(log_n, r, p, 32)
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "scrypt parameters"))?;
    let mut key = Zeroizing::new([0_u8; 32]);
    scrypt::scrypt(passphrase, salt, &params, key.as_mut())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "scrypt derive"))?;
    Ok(key)
}

/// Wrap a CA keypair under an Owner passphrase, producing a
/// `signetca/1` blob for offline storage. The passphrase wraps the key;
/// it is never a file recipient (§5.7).
///
/// # Errors
/// `field_malformed` if the scrypt parameters are rejected.
pub fn wrap_ca_key(ca: &CaKeypair, passphrase: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0_u8; 16];
    OsRng.fill_bytes(&mut salt);
    let wrap_key = derive_wrap_key(passphrase, &salt, CA_SCRYPT_LOG_N, CA_SCRYPT_R, CA_SCRYPT_P)?;
    let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let secret = ca.secret_bytes();
    let wrapped = cipher
        .encrypt((&nonce).into(), secret.as_slice())
        .map_err(|_| Refusal::new(RefusalCode::CaUnwrapFailed, "ca wrap seal"))?;

    let mut blob = Vec::new();
    blob.extend_from_slice(MAGIC_CA_KEY);
    signet_format::write_field(&mut blob, ca_tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(&mut blob, ca_tag::SCRYPT_LOG_N, &[CA_SCRYPT_LOG_N])?;
    signet_format::write_field(&mut blob, ca_tag::SCRYPT_R, &CA_SCRYPT_R.to_le_bytes())?;
    signet_format::write_field(&mut blob, ca_tag::SCRYPT_P, &CA_SCRYPT_P.to_le_bytes())?;
    signet_format::write_field(&mut blob, ca_tag::SALT, &salt)?;
    signet_format::write_field(&mut blob, ca_tag::WRAP_NONCE, &nonce)?;
    signet_format::write_field(&mut blob, ca_tag::WRAPPED_SECRET, &wrapped)?;
    Ok(blob)
}

/// Open a wrapped CA blob with its passphrase — the minting act.
///
/// # Errors
/// `ca_unwrap_failed` for a wrong passphrase or a tampered blob (the
/// AEAD check makes them indistinguishable, deliberately).
pub fn unwrap_ca_key(blob: &[u8], passphrase: &[u8]) -> Result<CaKeypair> {
    let region = strip_magic(blob, MAGIC_CA_KEY)?;
    let mut reader = signet_format::Reader::new(region)?;
    let mut log_n = None;
    let mut r_param = None;
    let mut p_param = None;
    let mut salt = None;
    let mut nonce = None;
    let mut wrapped = None;
    while let Some((field_tag, value)) = reader.field()? {
        match field_tag {
            ca_tag::SUITE => {
                if value.len() != 1 {
                    return Err(Refusal::new(RefusalCode::FieldMalformed, "ca suite"));
                }
                let _suite = Suite::from_byte(value[0], Suite::W1)?;
            }
            ca_tag::SCRYPT_LOG_N => {
                log_n = Some(
                    <[u8; 1]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "scrypt log_n"))?[0],
                );
            }
            ca_tag::SCRYPT_R => {
                r_param = Some(u32_field(value, "scrypt r")?);
            }
            ca_tag::SCRYPT_P => {
                p_param = Some(u32_field(value, "scrypt p")?);
            }
            ca_tag::SALT => salt = Some(value.to_vec()),
            ca_tag::WRAP_NONCE => {
                nonce = Some(
                    <[u8; 12]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "ca nonce"))?,
                );
            }
            ca_tag::WRAPPED_SECRET => wrapped = Some(value.to_vec()),
            _ => return Err(Refusal::new(RefusalCode::FieldUnknown, "ca blob field")),
        }
    }
    reader.finish()?;
    let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
    let wrap_key = derive_wrap_key(
        passphrase,
        &salt.ok_or_else(|| missing("ca salt"))?,
        log_n.ok_or_else(|| missing("ca log_n"))?,
        r_param.ok_or_else(|| missing("ca r"))?,
        p_param.ok_or_else(|| missing("ca p"))?,
    )?;
    let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
    let opened = cipher
        .decrypt(
            (&nonce.ok_or_else(|| missing("ca nonce"))?).into(),
            wrapped
                .ok_or_else(|| missing("ca wrapped secret"))?
                .as_slice(),
        )
        .map_err(|_| Refusal::new(RefusalCode::CaUnwrapFailed, "ca blob open"))?;
    let secret: [u8; 32] = opened
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::new(RefusalCode::CaUnwrapFailed, "ca secret length"))?;
    Ok(CaKeypair {
        signing: SigningKey::from_bytes(&secret),
    })
}

fn u32_field(value: &[u8], what: &'static str) -> Result<u32> {
    let bytes: [u8; 4] = value
        .try_into()
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, what))?;
    Ok(u32::from_le_bytes(bytes))
}

/// What a cert asks for. Validity is expressed as an absolute window
/// so issuance and verification share one clock reading discipline:
/// callers pass `now_unix_secs` explicitly — no hidden clock reads, so
/// tests and replays are deterministic.
#[derive(Debug, Clone)]
pub struct CertRequest {
    /// Principal name, e.g. `bloch-promoter`.
    pub principal: String,
    /// The holder key the cert names.
    pub holder: VerifyingKey,
    /// Window start, unix seconds.
    pub not_before: u64,
    /// Window end, unix seconds. `not_after - not_before` must be
    /// positive and at most `CERT_LIFETIME_MAX_SECS`.
    pub not_after: u64,
    /// Permitted act classes, e.g. `["promote"]`.
    pub act_classes: Vec<String>,
}

/// A parsed, signature-verified cert. Construction is only possible
/// through [`Cert::parse_and_verify`], so holding a `Cert` means the CA
/// signature checked out; window/principal/class checks are separate
/// named steps on top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    principal: String,
    holder: VerifyingKey,
    not_before: u64,
    not_after: u64,
    act_classes: Vec<String>,
    key_id: [u8; KEY_ID_BYTES],
}

impl Cert {
    /// The principal this cert names.
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The holder key this cert names.
    #[must_use]
    pub fn holder(&self) -> &VerifyingKey {
        &self.holder
    }

    /// Window start, unix seconds.
    #[must_use]
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// Window end, unix seconds.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// The permitted act classes.
    #[must_use]
    pub fn act_classes(&self) -> &[String] {
        &self.act_classes
    }

    /// The key-id (derived from the holder key).
    #[must_use]
    pub fn key_id(&self) -> &[u8; KEY_ID_BYTES] {
        &self.key_id
    }

    /// Mint a cert: validate the request, encode canonically, sign.
    ///
    /// # Errors
    /// `cert_lifetime_exceeds_cap` if the window is longer than 24 h
    /// or empty; `field_malformed` for bad principal/act-class text or
    /// an act-class set over `ACT_CLASSES_MAX`.
    pub fn issue(ca: &CaKeypair, request: &CertRequest) -> Result<Vec<u8>> {
        check_text(&request.principal, "cert principal")?;
        if request.act_classes.is_empty() || request.act_classes.len() > ACT_CLASSES_MAX {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "cert act classes",
            ));
        }
        for act_class in &request.act_classes {
            check_text(act_class, "cert act class")?;
        }
        let lifetime = request
            .not_after
            .checked_sub(request.not_before)
            .ok_or(Refusal::new(
                RefusalCode::CertLifetimeExceedsCap,
                "cert window inverted",
            ))?;
        if lifetime == 0 || lifetime > CERT_LIFETIME_MAX_SECS {
            return Err(Refusal::new(
                RefusalCode::CertLifetimeExceedsCap,
                "cert lifetime",
            ));
        }
        let key_id = key_id_for(&request.holder);

        let mut object = Vec::new();
        object.extend_from_slice(MAGIC_CERT);
        signet_format::write_field(&mut object, cert_tag::SUITE, &[Suite::W1.to_byte()])?;
        signet_format::write_field(
            &mut object,
            cert_tag::PRINCIPAL,
            request.principal.as_bytes(),
        )?;
        signet_format::write_field(
            &mut object,
            cert_tag::HOLDER_PUBLIC,
            request.holder.as_bytes(),
        )?;
        signet_format::write_field(
            &mut object,
            cert_tag::NOT_BEFORE,
            &u64_bytes(request.not_before),
        )?;
        signet_format::write_field(
            &mut object,
            cert_tag::NOT_AFTER,
            &u64_bytes(request.not_after),
        )?;
        signet_format::write_field(
            &mut object,
            cert_tag::ACT_CLASSES,
            &pack_act_classes(&request.act_classes)?,
        )?;
        signet_format::write_field(&mut object, cert_tag::KEY_ID, &key_id)?;
        let signature = ca.signing.sign(&object);
        signet_format::write_field(&mut object, cert_tag::SIGNATURE, &signature.to_bytes())?;
        Ok(object)
    }

    /// Parse a cert object and verify the CA signature over its exact
    /// bytes. Window, principal, and act-class checks are the caller's
    /// next steps ([`Cert::check_window`], [`Cert::authorize`]).
    ///
    /// # Errors
    /// Parse refusals from the framing layer; `cert_signature_invalid`
    /// if the CA signature does not verify over the presented bytes —
    /// any tampering with any field lands here.
    pub fn parse_and_verify(object: &[u8], ca_public: &CaPublic) -> Result<Self> {
        let region = strip_magic(object, MAGIC_CERT)?;
        let mut reader = signet_format::Reader::new(region)?;
        let mut principal = None;
        let mut holder = None;
        let mut not_before = None;
        let mut not_after = None;
        let mut act_classes = None;
        let mut key_id = None;
        let mut signature = None;
        let mut signed_end = 0_usize;
        let mut consumed = 0_usize;
        while let Some((field_tag, value)) = reader.field()? {
            let field_len = 5 + value.len();
            if field_tag == cert_tag::SIGNATURE {
                signature = Some(<[u8; 64]>::try_from(value).map_err(|_| {
                    Refusal::new(RefusalCode::FieldMalformed, "cert signature length")
                })?);
                signed_end = MAGIC_CERT.len() + consumed;
            }
            match field_tag {
                cert_tag::SUITE => {
                    if value.len() != 1 {
                        return Err(Refusal::new(RefusalCode::FieldMalformed, "cert suite"));
                    }
                    let _suite = Suite::from_byte(value[0], Suite::W1)?;
                }
                cert_tag::PRINCIPAL => {
                    principal = Some(text_from_field(value, "cert principal")?.to_string());
                }
                cert_tag::HOLDER_PUBLIC => {
                    let bytes: [u8; 32] = value.try_into().map_err(|_| {
                        Refusal::new(RefusalCode::FieldMalformed, "cert holder key")
                    })?;
                    holder = Some(VerifyingKey::from_bytes(&bytes).map_err(|_| {
                        Refusal::new(RefusalCode::FieldMalformed, "cert holder key")
                    })?);
                }
                cert_tag::NOT_BEFORE => {
                    not_before = Some(u64_from_field(value, "cert not_before")?);
                }
                cert_tag::NOT_AFTER => not_after = Some(u64_from_field(value, "cert not_after")?),
                cert_tag::ACT_CLASSES => act_classes = Some(unpack_act_classes(value)?),
                cert_tag::KEY_ID => {
                    key_id =
                        Some(<[u8; KEY_ID_BYTES]>::try_from(value).map_err(|_| {
                            Refusal::new(RefusalCode::FieldMalformed, "cert key id")
                        })?);
                }
                cert_tag::SIGNATURE => {}
                _ => return Err(Refusal::new(RefusalCode::FieldUnknown, "cert field")),
            }
            consumed += field_len;
        }
        reader.finish()?;
        let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
        let signature_bytes = signature.ok_or_else(|| missing("cert signature"))?;
        let signature = Signature::from_bytes(&signature_bytes);
        ca_public
            .verifying_key
            .verify(&object[..signed_end], &signature)
            .map_err(|_| Refusal::new(RefusalCode::CertSignatureInvalid, "cert signature"))?;
        let holder = holder.ok_or_else(|| missing("cert holder"))?;
        let key_id = key_id.ok_or_else(|| missing("cert key id"))?;
        if key_id != key_id_for(&holder) {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "cert key id mismatch",
            ));
        }
        Ok(Self {
            principal: principal.ok_or_else(|| missing("cert principal"))?,
            holder,
            not_before: not_before.ok_or_else(|| missing("cert not_before"))?,
            not_after: not_after.ok_or_else(|| missing("cert not_after"))?,
            act_classes: act_classes.ok_or_else(|| missing("cert act classes"))?,
            key_id,
        })
    }

    /// Check the validity window against `now_unix_secs`.
    ///
    /// # Errors
    /// `cert_not_yet_valid` before the window; `cert_expired` at or
    /// after its end (revocation is expiry).
    pub fn check_window(&self, now_unix_secs: u64) -> Result<()> {
        if now_unix_secs < self.not_before {
            return Err(Refusal::new(RefusalCode::CertNotYetValid, "cert window"));
        }
        if now_unix_secs >= self.not_after {
            return Err(Refusal::new(RefusalCode::CertExpired, "cert window"));
        }
        Ok(())
    }

    /// Authorise one act: window + principal + act class, in that
    /// order, each refusal named — the exact check a promote route
    /// performs (determination §4.5's ordering: who, then may).
    ///
    /// # Errors
    /// `cert_not_yet_valid` / `cert_expired` for the window;
    /// `cert_wrong_principal` for a different principal;
    /// `cert_act_class_denied` if the class is not on the cert.
    pub fn authorize(
        &self,
        now_unix_secs: u64,
        required_principal: &str,
        required_act_class: &str,
    ) -> Result<()> {
        self.check_window(now_unix_secs)?;
        if self.principal != required_principal {
            return Err(Refusal::new(
                RefusalCode::CertWrongPrincipal,
                "cert principal",
            ));
        }
        if !self
            .act_classes
            .iter()
            .any(|class| class == required_act_class)
        {
            return Err(Refusal::new(
                RefusalCode::CertActClassDenied,
                "cert act class",
            ));
        }
        Ok(())
    }
}

/// Pack act classes into one field value: `count: u32`, then per class
/// `len: u32` + UTF-8 bytes (the stanza-packing discipline).
fn pack_act_classes(classes: &[String]) -> Result<Vec<u8>> {
    let count = u32::try_from(classes.len())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "act class count"))?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for class in classes {
        let len = u32::try_from(class.len())
            .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "act class length"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(class.as_bytes());
    }
    Ok(out)
}

fn unpack_act_classes(packed: &[u8]) -> Result<Vec<String>> {
    let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
    if packed.len() < 4 {
        return Err(malformed("act class region"));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if count == 0 || count > ACT_CLASSES_MAX {
        return Err(malformed("act class count"));
    }
    let mut classes = Vec::with_capacity(count);
    let mut offset = 4_usize;
    for _ in 0..count {
        if packed.len() - offset < 4 {
            return Err(Refusal::new(
                RefusalCode::ParseTruncated,
                "act class length",
            ));
        }
        let len = u32::from_le_bytes([
            packed[offset],
            packed[offset + 1],
            packed[offset + 2],
            packed[offset + 3],
        ]) as usize;
        offset += 4;
        if packed.len() - offset < len {
            return Err(Refusal::new(RefusalCode::ParseTruncated, "act class body"));
        }
        let text = text_from_field(&packed[offset..offset + len], "cert act class")?;
        classes.push(text.to_string());
        offset += len;
    }
    if offset != packed.len() {
        return Err(Refusal::new(
            RefusalCode::ParseTrailingBytes,
            "act class region tail",
        ));
    }
    Ok(classes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_format::hex_decode;

    const NOW: u64 = 1_796_000_000; // arbitrary fixed "now" for tests

    fn bloch_promoter_request(holder: &HolderKey) -> CertRequest {
        CertRequest {
            principal: "bloch-promoter".to_string(),
            holder: holder.verifying_key(),
            not_before: NOW,
            not_after: NOW + CERT_LIFETIME_DEFAULT_SECS,
            act_classes: vec!["promote".to_string()],
        }
    }

    fn mint_bloch_cert() -> (CaKeypair, HolderKey, Vec<u8>) {
        let ca = CaKeypair::generate();
        let holder = HolderKey::generate();
        let cert = Cert::issue(&ca, &bloch_promoter_request(&holder)).expect("issue");
        (ca, holder, cert)
    }

    #[test]
    fn ed25519_matches_rfc8032_test_1() {
        // RFC 8032 §7.1 TEST 1, copied verbatim from the RFC text.
        let secret = hex_decode(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            32,
        )
        .expect("secret");
        let holder =
            HolderKey::from_secret_bytes(&<[u8; 32]>::try_from(secret.as_slice()).expect("len"));
        assert_eq!(
            signet_format::hex_encode(holder.verifying_key().as_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature = holder.sign(b"");
        assert_eq!(
            signet_format::hex_encode(&signature.to_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }

    #[test]
    fn ca_wrap_unwrap_round_trips() {
        let ca = CaKeypair::generate();
        let blob = wrap_ca_key(&ca, b"owner passphrase").expect("wrap");
        assert!(blob.starts_with(MAGIC_CA_KEY));
        let restored = unwrap_ca_key(&blob, b"owner passphrase").expect("unwrap");
        assert_eq!(restored.public().as_bytes(), ca.public().as_bytes());
    }

    #[test]
    fn ca_wrong_passphrase_is_refused() {
        let ca = CaKeypair::generate();
        let blob = wrap_ca_key(&ca, b"right passphrase").expect("wrap");
        let err = unwrap_ca_key(&blob, b"wrong passphrase").expect_err("wrong passphrase refused");
        assert_eq!(err.code, RefusalCode::CaUnwrapFailed);
    }

    #[test]
    fn ca_tampered_blob_is_refused() {
        let ca = CaKeypair::generate();
        let mut blob = wrap_ca_key(&ca, b"passphrase").expect("wrap");
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        let err = unwrap_ca_key(&blob, b"passphrase").expect_err("tampered blob refused");
        assert_eq!(err.code, RefusalCode::CaUnwrapFailed);
    }

    #[test]
    fn bloch_promoter_cert_authorises_promote() {
        // The Phase-1 positive control in miniature: a valid cert for
        // bloch-promoter authorises the promote act class in-window.
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify");
        assert_eq!(cert.principal(), "bloch-promoter");
        assert_eq!(
            cert.not_after() - cert.not_before(),
            CERT_LIFETIME_DEFAULT_SECS
        );
        cert.authorize(NOW + 60, "bloch-promoter", "promote")
            .expect("authorised");
    }

    #[test]
    fn expired_cert_is_refused_by_name() {
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify");
        let err = cert
            .authorize(
                NOW + CERT_LIFETIME_DEFAULT_SECS,
                "bloch-promoter",
                "promote",
            )
            .expect_err("expired cert refused");
        assert_eq!(err.code, RefusalCode::CertExpired);
    }

    #[test]
    fn not_yet_valid_cert_is_refused_by_name() {
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify");
        let err = cert
            .authorize(NOW - 1, "bloch-promoter", "promote")
            .expect_err("early cert refused");
        assert_eq!(err.code, RefusalCode::CertNotYetValid);
    }

    #[test]
    fn wrong_principal_is_refused_by_name() {
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify");
        let err = cert
            .authorize(NOW + 60, "phlow-dispatcher", "promote")
            .expect_err("wrong principal refused");
        assert_eq!(err.code, RefusalCode::CertWrongPrincipal);
    }

    #[test]
    fn wrong_act_class_is_refused_by_name() {
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let cert = Cert::parse_and_verify(&cert_bytes, &ca.public()).expect("verify");
        let err = cert
            .authorize(NOW + 60, "bloch-promoter", "unwrap:repo-secrets")
            .expect_err("wrong act class refused");
        assert_eq!(err.code, RefusalCode::CertActClassDenied);
    }

    #[test]
    fn over_cap_lifetime_is_refused_at_issuance() {
        let ca = CaKeypair::generate();
        let holder = HolderKey::generate();
        let mut request = bloch_promoter_request(&holder);
        request.not_after = NOW + CERT_LIFETIME_MAX_SECS + 1;
        let err = Cert::issue(&ca, &request).expect_err("over-cap lifetime refused");
        assert_eq!(err.code, RefusalCode::CertLifetimeExceedsCap);
    }

    #[test]
    fn tampered_cert_fails_signature() {
        let (ca, _holder, cert_bytes) = mint_bloch_cert();
        let mut tampered = cert_bytes.clone();
        // Flip a byte inside the principal field value: the signature
        // covers it, so verification must fail by name.
        let pos = tampered
            .windows(b"bloch-promoter".len())
            .position(|w| w == b"bloch-promoter")
            .expect("principal present in encoding");
        tampered[pos] ^= 0x01;
        let err =
            Cert::parse_and_verify(&tampered, &ca.public()).expect_err("tampered cert refused");
        assert_eq!(err.code, RefusalCode::CertSignatureInvalid);
    }

    #[test]
    fn foreign_ca_signature_is_refused() {
        let (_ca, _holder, cert_bytes) = mint_bloch_cert();
        let other_ca = CaKeypair::generate();
        let err = Cert::parse_and_verify(&cert_bytes, &other_ca.public())
            .expect_err("foreign CA refused");
        assert_eq!(err.code, RefusalCode::CertSignatureInvalid);
    }
}
