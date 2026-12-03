//! Signet object formats: versioned suites, strict field framing, and the
//! family's closed refusal vocabulary.
//!
//! Design of record: `~/workspace/pq-tooling-determination-20261202/
//! DETERMINATION.md` §4.1/§4.2. Three object types share one envelope
//! discipline — `signetfile/1`, `signetcert/1`, `signetatt/1` — each a
//! short ASCII magic line followed by length-prefixed fields. Parsers are
//! strict: unknown fields, duplicate fields, trailing bytes, and
//! non-canonical encodings are refusals, never warnings. There is no
//! negotiation anywhere in the family: a producer emits exactly one
//! suite; a consumer accepts a named set and refuses the rest by name.
//!
//! This crate contains no cryptography beyond a SHA-256 convenience
//! wrapper over the audited `sha2` crate. Primitives are never
//! hand-rolled in this family (determination §0).

#![forbid(unsafe_code)]

use core::fmt;

/// Magic line opening a `signetfile/1` envelope-encrypted file object.
pub const MAGIC_FILE: &[u8] = b"signetfile/1\n";
/// Magic line opening a `signetcert/1` principal certificate object.
pub const MAGIC_CERT: &[u8] = b"signetcert/1\n";
/// Magic line opening a `signetatt/1` attestation object.
pub const MAGIC_ATTEST: &[u8] = b"signetatt/1\n";
/// Magic line opening a wrapped CA key object.
pub const MAGIC_CA_KEY: &[u8] = b"signetca/1\n";
/// Magic line opening a `signetstruct/1` structured document
/// (value-level encryption, determination §4.3.5; tranche 2).
pub const MAGIC_STRUCT: &[u8] = b"signetstruct/1\n";

/// Largest input any parser in the family will accept, in bytes.
/// Inputs are validated against this before any allocation proportional
/// to their claimed length.
pub const INPUT_BYTES_MAX: usize = 1 << 26; // 64 MiB
/// Largest single field value, in bytes. The biggest legitimate field is
/// an ML-KEM-768 encapsulation key (1184 bytes); this leaves headroom
/// without admitting unbounded fields.
pub const FIELD_BYTES_MAX: usize = 1 << 16; // 64 KiB
/// Largest field count in one object.
pub const FIELD_COUNT_MAX: usize = 32;
/// Largest principal / context / verdict string, in bytes.
pub const TEXT_BYTES_MAX: usize = 256;

/// A closed vocabulary of refusal codes (determination §4.0: every
/// refusal names its reason; the bloch hardening's
/// `proposal_hash_mismatch` style is the model). New refusals are added
/// here, never invented at call sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    /// Input exceeds a named size limit.
    InputTooLarge,
    /// Object does not start with the expected magic line.
    MagicMismatch,
    /// Field framing is truncated mid-field.
    ParseTruncated,
    /// Bytes remain after the final field.
    ParseTrailingBytes,
    /// A field tag the object type does not define.
    FieldUnknown,
    /// The same field tag appears twice.
    FieldDuplicate,
    /// A required field is absent.
    FieldMissing,
    /// A field's value has the wrong length or encoding.
    FieldMalformed,
    /// The suite identifier is not one this build knows.
    SuiteUnknown,
    /// The suite identifier is known but below the consumer's floor.
    SuiteRefused,
    /// No stanza in the envelope could be opened by this recipient.
    StanzaNotFound,
    /// A stanza's wrapped key failed AEAD verification (tampered stanza,
    /// wrong recipient key, or corrupted ciphertext).
    UnwrapFailed,
    /// The header HMAC does not match the header bytes presented.
    HeaderMacMismatch,
    /// A payload chunk failed AEAD verification.
    PayloadTagMismatch,
    /// The payload ends without a last-chunk flag, or has bytes after it.
    PayloadTruncated,
    /// The passphrase-wrapped CA key failed to open (wrong passphrase or
    /// tampered blob).
    CaUnwrapFailed,
    /// The requested cert lifetime exceeds the hard cap.
    CertLifetimeExceedsCap,
    /// The cert's validity window has not started.
    CertNotYetValid,
    /// The cert's validity window has ended. Revocation is expiry.
    CertExpired,
    /// The cert names a different principal than the act requires.
    CertWrongPrincipal,
    /// The cert does not carry the act class the act requires.
    CertActClassDenied,
    /// The CA signature over the cert does not verify.
    CertSignatureInvalid,
    /// The attestation's content hash does not match the presented bytes.
    AttestationHashMismatch,
    /// The attestation's context string does not match the act's context.
    AttestationContextMismatch,
    /// The attestation's window has not started.
    AttestationNotYetValid,
    /// The attestation's window has ended.
    AttestationExpired,
    /// The holder signature over the attestation does not verify.
    AttestationSignatureInvalid,
    /// The lane wall refuses this flow (content label may not cross).
    LaneWallRefusal,
    /// The signing daemon is not implemented yet (scaffold tranche).
    DaemonNotImplemented,
    /// A threshold parameter is outside the family's floor: threshold
    /// below 2, above the share/group count, or a zero share count
    /// (sharks audit C3; closes F4).
    ThresholdInvalid,
    /// Fewer distinct shares were presented than the threshold
    /// requires (sharks audit C4).
    SharesBelowThreshold,
    /// A presented share has x = 0 — a forged share that would dictate
    /// reconstruction (sharks audit C4; closes F2).
    ShareXZero,
    /// Two presented shares carry the same x (sharks audit C4;
    /// closes F3).
    ShareDuplicateX,
    /// Presented shares do not all have the expected length
    /// (sharks audit C4).
    ShareLengthMismatch,
    /// Not enough key groups were satisfied to meet the file's group
    /// threshold (determination §4.3.3).
    GroupThresholdUnmet,
    /// A daemon request arrived with no cert at all (determination
    /// §6, T1 drill: the bare agent gets this and a log line).
    CertMissing,
    /// The presented cert names a different holder key than the
    /// daemon holds, so the daemon cannot act as that principal.
    CertHolderMismatch,
}

impl RefusalCode {
    /// The stable snake-case name recorded in logs and tool output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputTooLarge => "input_too_large",
            Self::MagicMismatch => "magic_mismatch",
            Self::ParseTruncated => "parse_truncated",
            Self::ParseTrailingBytes => "parse_trailing_bytes",
            Self::FieldUnknown => "field_unknown",
            Self::FieldDuplicate => "field_duplicate",
            Self::FieldMissing => "field_missing",
            Self::FieldMalformed => "field_malformed",
            Self::SuiteUnknown => "suite_unknown",
            Self::SuiteRefused => "suite_refused",
            Self::StanzaNotFound => "stanza_not_found",
            Self::UnwrapFailed => "unwrap_failed",
            Self::HeaderMacMismatch => "header_mac_mismatch",
            Self::PayloadTagMismatch => "payload_tag_mismatch",
            Self::PayloadTruncated => "payload_truncated",
            Self::CaUnwrapFailed => "ca_unwrap_failed",
            Self::CertLifetimeExceedsCap => "cert_lifetime_exceeds_cap",
            Self::CertNotYetValid => "cert_not_yet_valid",
            Self::CertExpired => "cert_expired",
            Self::CertWrongPrincipal => "cert_wrong_principal",
            Self::CertActClassDenied => "cert_act_class_denied",
            Self::CertSignatureInvalid => "cert_signature_invalid",
            Self::AttestationHashMismatch => "attestation_hash_mismatch",
            Self::AttestationContextMismatch => "attestation_context_mismatch",
            Self::AttestationNotYetValid => "attestation_not_yet_valid",
            Self::AttestationExpired => "attestation_expired",
            Self::AttestationSignatureInvalid => "attestation_signature_invalid",
            Self::LaneWallRefusal => "lane_wall_refusal",
            Self::DaemonNotImplemented => "daemon_not_implemented",
            Self::ThresholdInvalid => "threshold_invalid",
            Self::SharesBelowThreshold => "shares_below_threshold",
            Self::ShareXZero => "share_x_zero",
            Self::ShareDuplicateX => "share_duplicate_x",
            Self::ShareLengthMismatch => "share_length_mismatch",
            Self::GroupThresholdUnmet => "group_threshold_unmet",
            Self::CertMissing => "cert_missing",
            Self::CertHolderMismatch => "cert_holder_mismatch",
        }
    }

    /// Every code in the vocabulary, for the `from_name` round-trip
    /// test and for consumers that enumerate refusals.
    pub const ALL: &[Self] = &[
        Self::InputTooLarge,
        Self::MagicMismatch,
        Self::ParseTruncated,
        Self::ParseTrailingBytes,
        Self::FieldUnknown,
        Self::FieldDuplicate,
        Self::FieldMissing,
        Self::FieldMalformed,
        Self::SuiteUnknown,
        Self::SuiteRefused,
        Self::StanzaNotFound,
        Self::UnwrapFailed,
        Self::HeaderMacMismatch,
        Self::PayloadTagMismatch,
        Self::PayloadTruncated,
        Self::CaUnwrapFailed,
        Self::CertLifetimeExceedsCap,
        Self::CertNotYetValid,
        Self::CertExpired,
        Self::CertWrongPrincipal,
        Self::CertActClassDenied,
        Self::CertSignatureInvalid,
        Self::AttestationHashMismatch,
        Self::AttestationContextMismatch,
        Self::AttestationNotYetValid,
        Self::AttestationExpired,
        Self::AttestationSignatureInvalid,
        Self::LaneWallRefusal,
        Self::DaemonNotImplemented,
        Self::ThresholdInvalid,
        Self::SharesBelowThreshold,
        Self::ShareXZero,
        Self::ShareDuplicateX,
        Self::ShareLengthMismatch,
        Self::GroupThresholdUnmet,
        Self::CertMissing,
        Self::CertHolderMismatch,
    ];

    /// Decode a code from its stable snake-case name (the daemon wire
    /// format carries refusal names). Unknown names are refused.
    ///
    /// # Errors
    /// `field_malformed` for a name outside the vocabulary.
    pub fn from_name(name: &str) -> Result<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == name)
            .ok_or_else(|| Refusal::new(RefusalCode::FieldMalformed, "refusal code name"))
    }
}

/// One refusal: a code from the closed vocabulary plus a bounded,
/// secret-free context string saying where it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Machine-readable reason.
    pub code: RefusalCode,
    /// Human-readable location/context. Never carries key material.
    pub context: &'static str,
}

impl Refusal {
    /// Build a refusal from a code and a static context label.
    #[must_use]
    pub const fn new(code: RefusalCode, context: &'static str) -> Self {
        Self { code, context }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.context)
    }
}

impl std::error::Error for Refusal {}

/// The family's result type: a value, or a named refusal.
pub type Result<T> = core::result::Result<T, Refusal>;

/// An algorithm suite identifier (determination §4.2). Format v1 defines
/// exactly one suite; a new suite is a new identifier, never a
/// reinterpretation of an old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite(u8);

impl Suite {
    /// Suite W1: X25519 + ML-KEM-768 hybrid wrap, ChaCha20-Poly1305
    /// STREAM payload, HMAC-SHA-256 header, Ed25519 signatures.
    pub const W1: Self = Self(0x01);

    /// The wire byte for this suite.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// Decode a suite byte under a consumer floor. Known-but-below-floor
    /// refuses as `suite_refused`; anything else as `suite_unknown`.
    /// There is no fallback (determination §4.2, adversary T5).
    ///
    /// # Errors
    /// `suite_refused` for suite 0 (the pre-W1 placeholder, below every
    /// floor); `suite_unknown` for any other unrecognised byte.
    pub fn from_byte(byte: u8, floor: Self) -> Result<Self> {
        let suite = Self(byte);
        if suite == Self::W1 {
            if suite.0 >= floor.0 {
                return Ok(suite);
            }
            return Err(Refusal::new(RefusalCode::SuiteRefused, "suite below floor"));
        }
        if byte == 0 {
            return Err(Refusal::new(RefusalCode::SuiteRefused, "null suite"));
        }
        Err(Refusal::new(
            RefusalCode::SuiteUnknown,
            "unrecognised suite byte",
        ))
    }
}

/// Append one field (`tag: u8`, `len: u32` little-endian, value bytes)
/// to `out`. Callers bound-check the value before calling.
///
/// # Errors
/// `field_malformed` if the value exceeds `FIELD_BYTES_MAX`.
pub fn write_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    if value.len() > FIELD_BYTES_MAX {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "field value too large",
        ));
    }
    let len = u32::try_from(value.len())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "field length overflow"))?;
    out.push(tag);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// A strict cursor over one object's field region. Construct via
/// [`Reader::new`]; pull fields with [`Reader::field`]; finish with
/// [`Reader::finish`] to prove nothing was left unread.
pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    seen_tags: [bool; 256],
    fields_read: usize,
}

impl<'a> Reader<'a> {
    /// Start reading the field region that follows an object's magic.
    ///
    /// # Errors
    /// `input_too_large` if the region exceeds `INPUT_BYTES_MAX`.
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > INPUT_BYTES_MAX {
            return Err(Refusal::new(RefusalCode::InputTooLarge, "object region"));
        }
        Ok(Self {
            bytes,
            offset: 0,
            seen_tags: [false; 256],
            fields_read: 0,
        })
    }

    /// Read the next field, returning its tag and value. Field order is
    /// part of each object type's definition; the caller matches tags.
    ///
    /// # Errors
    /// `parse_truncated` if the framing runs past the end;
    /// `field_duplicate` if the tag was already read;
    /// `field_malformed` if the declared length exceeds the field cap.
    pub fn field(&mut self) -> Result<Option<(u8, &'a [u8])>> {
        if self.offset == self.bytes.len() {
            return Ok(None);
        }
        if self.fields_read >= FIELD_COUNT_MAX {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "field count over cap",
            ));
        }
        let rest = &self.bytes[self.offset..];
        if rest.len() < 5 {
            return Err(Refusal::new(RefusalCode::ParseTruncated, "field header"));
        }
        let tag = rest[0];
        let len = u32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        if len > FIELD_BYTES_MAX {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "field length over cap",
            ));
        }
        let end = 5_usize.checked_add(len).ok_or(Refusal::new(
            RefusalCode::FieldMalformed,
            "field length overflow",
        ))?;
        if rest.len() < end {
            return Err(Refusal::new(RefusalCode::ParseTruncated, "field value"));
        }
        if self.seen_tags[tag as usize] {
            return Err(Refusal::new(
                RefusalCode::FieldDuplicate,
                "duplicate field tag",
            ));
        }
        self.seen_tags[tag as usize] = true;
        self.fields_read += 1;
        self.offset += end;
        Ok(Some((tag, &rest[5..end])))
    }

    /// Prove the object ended exactly where the caller stopped reading.
    ///
    /// # Errors
    /// `parse_trailing_bytes` if unread bytes remain.
    pub fn finish(self) -> Result<()> {
        if self.offset != self.bytes.len() {
            return Err(Refusal::new(RefusalCode::ParseTrailingBytes, "object tail"));
        }
        Ok(())
    }
}

/// Split an object into its field region, checking the magic line.
///
/// # Errors
/// `input_too_large` for oversized input; `magic_mismatch` if the
/// object does not start with `magic`.
pub fn strip_magic<'a>(object: &'a [u8], magic: &[u8]) -> Result<&'a [u8]> {
    if object.len() > INPUT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "object"));
    }
    if !object.starts_with(magic) {
        return Err(Refusal::new(RefusalCode::MagicMismatch, "object magic"));
    }
    Ok(&object[magic.len()..])
}

/// SHA-256 over `data` (audited `sha2` crate; a convenience so callers
/// do not each wire the hasher).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase hex encoding, for key-ids and log lines. Output length is
/// exactly `2 * data.len()`; callers bound `data` before calling.
#[must_use]
pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase/uppercase hex of exactly `expected_len` bytes.
///
/// # Errors
/// `field_malformed` on odd length, wrong byte count, or non-hex input.
pub fn hex_decode(text: &str, expected_len: usize) -> Result<Vec<u8>> {
    let malformed = || Refusal::new(RefusalCode::FieldMalformed, "hex value");
    if text.len() != expected_len * 2 {
        return Err(malformed());
    }
    let mut out = Vec::with_capacity(expected_len);
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(malformed)?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(malformed)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Validate a principal/context/verdict string: non-empty and within
/// `TEXT_BYTES_MAX` (UTF-8 is guaranteed by `&str`).
///
/// # Errors
/// `field_malformed` on an empty or oversized string.
pub fn check_text(text: &str, what: &'static str) -> Result<()> {
    if text.is_empty() || text.len() > TEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::FieldMalformed, what));
    }
    Ok(())
}

/// Decode a text field's bytes back into a checked `&str`.
///
/// # Errors
/// `field_malformed` on invalid UTF-8, empty, or oversized values.
pub fn text_from_field<'a>(bytes: &'a [u8], what: &'static str) -> Result<&'a str> {
    let text =
        core::str::from_utf8(bytes).map_err(|_| Refusal::new(RefusalCode::FieldMalformed, what))?;
    check_text(text, what)?;
    Ok(text)
}

/// Encode a `u64` as 8 little-endian bytes (validity windows, counters).
#[must_use]
pub fn u64_bytes(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

/// Decode an 8-byte little-endian field into a `u64`.
///
/// # Errors
/// `field_malformed` if the field is not exactly 8 bytes.
pub fn u64_from_field(bytes: &[u8], what: &'static str) -> Result<u64> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, what))?;
    Ok(u64::from_le_bytes(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_w1_round_trips() {
        let suite = Suite::from_byte(0x01, Suite::W1).expect("W1 accepted");
        assert_eq!(suite, Suite::W1);
        assert_eq!(suite.to_byte(), 0x01);
    }

    #[test]
    fn suite_zero_is_refused_not_unknown() {
        let err = Suite::from_byte(0x00, Suite::W1).expect_err("null suite refused");
        assert_eq!(err.code, RefusalCode::SuiteRefused);
    }

    #[test]
    fn suite_unrecognised_byte_is_unknown() {
        let err = Suite::from_byte(0x7f, Suite::W1).expect_err("unknown suite refused");
        assert_eq!(err.code, RefusalCode::SuiteUnknown);
    }

    #[test]
    fn field_framing_round_trips() {
        let mut out = Vec::new();
        write_field(&mut out, 1, b"abc").expect("write 1");
        write_field(&mut out, 2, &[0_u8; 4]).expect("write 2");
        let mut reader = Reader::new(&out).expect("reader");
        assert_eq!(reader.field().expect("f1"), Some((1, &b"abc"[..])));
        assert_eq!(reader.field().expect("f2"), Some((2, &[0_u8; 4][..])));
        assert_eq!(reader.field().expect("eof"), None);
        reader.finish().expect("finish");
    }

    #[test]
    fn duplicate_field_is_refused() {
        let mut out = Vec::new();
        write_field(&mut out, 1, b"a").expect("write 1");
        write_field(&mut out, 1, b"b").expect("write 2");
        let mut reader = Reader::new(&out).expect("reader");
        let _ = reader.field().expect("first field ok");
        let err = reader.field().expect_err("duplicate refused");
        assert_eq!(err.code, RefusalCode::FieldDuplicate);
    }

    #[test]
    fn truncated_field_is_refused() {
        let mut out = Vec::new();
        write_field(&mut out, 1, b"abcdef").expect("write");
        out.truncate(7);
        let mut reader = Reader::new(&out).expect("reader");
        let err = reader.field().expect_err("truncation refused");
        assert_eq!(err.code, RefusalCode::ParseTruncated);
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut out = Vec::new();
        write_field(&mut out, 1, b"a").expect("write");
        out.extend_from_slice(&[9_u8, 9, 9, 9, 9, 9]);
        let mut reader = Reader::new(&out).expect("reader");
        let _ = reader.field().expect("first field ok");
        // Six leftover bytes parse as a bogus field header claiming a
        // huge length: the refusal must still be a named parse refusal.
        let err = reader.field().expect_err("tail refused");
        assert!(matches!(
            err.code,
            RefusalCode::ParseTruncated | RefusalCode::FieldMalformed
        ));
    }

    #[test]
    fn wrong_magic_is_refused() {
        let err = strip_magic(b"signetcert/1\nx", MAGIC_FILE).expect_err("magic refused");
        assert_eq!(err.code, RefusalCode::MagicMismatch);
    }

    #[test]
    fn hex_round_trips() {
        let bytes = [0x00_u8, 0xab, 0xff, 0x10];
        let text = hex_encode(&bytes);
        assert_eq!(text, "00abff10");
        let back = hex_decode(&text, 4).expect("decode");
        assert_eq!(back, bytes);
    }

    #[test]
    fn hex_wrong_length_is_refused() {
        let err = hex_decode("00ab", 4).expect_err("short hex refused");
        assert_eq!(err.code, RefusalCode::FieldMalformed);
    }

    #[test]
    fn refusal_codes_round_trip_through_names() {
        for code in RefusalCode::ALL {
            let back = RefusalCode::from_name(code.as_str()).expect("own name decodes");
            assert_eq!(back, *code);
        }
        let err = RefusalCode::from_name("not_a_code").expect_err("unknown name refused");
        assert_eq!(err.code, RefusalCode::FieldMalformed);
    }

    #[test]
    fn sha256_empty_matches_standard() {
        // SHA-256("") from FIPS 180-4 examples.
        let digest = sha256(b"");
        assert_eq!(
            hex_encode(&digest),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
