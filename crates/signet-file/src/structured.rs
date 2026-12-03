//! Structured mode: value-level encryption for path-addressed
//! documents (determination §4.3.5; the SOPS mechanism, §2.2).
//!
//! A document is a sequence of lines. A *content line* is
//! `path <sep> value` where `<sep>` is the first `:` or `=` on the
//! line and the path is a token of `[A-Za-z0-9._/-]`; every other
//! line (comments, blanks, anything else) is a *raw line* and passes
//! through untouched. Sealing replaces the value of each
//! caller-named secret path with `signet1:<hex>` — the hex of
//! `nonce ‖ ChaCha20-Poly1305(file_key, nonce, value, aad = path)` —
//! so keys stay readable and diffable while values cannot be
//! transplanted between paths undetected: a moved value fails its
//! tag check under the new path's AAD.
//!
//! The whole structure is authenticated: an HMAC keyed from the file
//! key covers the header and every line's prefix, kind, and newline
//! shape, so renaming a path, reordering lines, or editing a plain
//! value fails at the MAC before any value is decrypted. The file
//! key itself is wrapped in ordinary recipient stanzas, exactly as
//! in the whole-file format.
//!
//! Foundation scope (tranche 2): this grammar covers ENV-style and
//! simple config documents — the R2 workload's shape. Full YAML /
//! JSON / TOML adapters are Phase-2 sweep work and are named as a
//! remainder in the tranche record; the format, the round-trip, and
//! the refusal discipline land here.

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use signet_format::{MAGIC_STRUCT, Refusal, RefusalCode, Result, Suite, strip_magic};
use signet_kem::{FILE_KEY_BYTES, RecipientKeypair, RecipientPublic};
use zeroize::Zeroizing;

use super::{
    PLAINTEXT_BYTES_MAX, RECIPIENTS_MAX, constant_time_eq, header_mac, pack_stanzas, unpack_stanzas,
};

/// The token prefix marking a sealed value in a structured body.
const SEALED_PREFIX: &[u8] = b"signet1:";
/// AEAD tag appended to each sealed value.
const TAG_BYTES: usize = 16;
/// Per-value nonce length.
const NONCE_BYTES: usize = 12;
/// Largest single value this mode seals, in bytes.
const VALUE_BYTES_MAX: usize = signet_format::FIELD_BYTES_MAX;

/// Header field tags for `signetstruct/1`. The MAC field is last and
/// covers the header bytes before it plus the body structure input.
mod tag {
    pub const SUITE: u8 = 1;
    pub const STANZAS: u8 = 2;
    pub const HEADER_MAC: u8 = 3;
}

/// One parsed document line.
struct DocLine<'a> {
    /// Everything before the value (path, separator, spacing); for a
    /// raw line, the whole line content.
    prefix: &'a [u8],
    /// The key path, for a content line.
    path: Option<&'a [u8]>,
    /// The value bytes (after the separator and its spacing).
    value: &'a [u8],
    /// Whether the line ended with `\n` in the source.
    newline: bool,
}

fn valid_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= signet_format::TEXT_BYTES_MAX
        && path
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn parse_line(content: &[u8], newline: bool) -> DocLine<'_> {
    let raw = DocLine {
        prefix: content,
        path: None,
        value: &[],
        newline,
    };
    let separator = content.iter().position(|b| *b == b':' || *b == b'=');
    let Some(separator) = separator else {
        return raw;
    };
    let left = &content[..separator];
    let path_start = left.iter().position(|b| *b != b' ' && *b != b'\t');
    let path_end = left
        .iter()
        .rposition(|b| *b != b' ' && *b != b'\t')
        .map(|index| index + 1);
    let (Some(start), Some(end)) = (path_start, path_end) else {
        return raw;
    };
    let path = &left[start..end];
    if !valid_path(path) {
        return raw;
    }
    // The path must be the whole trimmed left side: leading text that
    // is not the path (e.g. a comment marker) makes this a raw line.
    if start != 0 && left[..start].iter().any(|b| *b != b' ' && *b != b'\t') {
        return raw;
    }
    let mut value_start = separator + 1;
    while value_start < content.len()
        && (content[value_start] == b' ' || content[value_start] == b'\t')
    {
        value_start += 1;
    }
    DocLine {
        prefix: &content[..value_start],
        path: Some(path),
        value: &content[value_start..],
        newline,
    }
}

/// Split a document into parsed lines, preserving exact bytes.
fn parse_document(document: &[u8]) -> Vec<DocLine<'_>> {
    let mut lines = Vec::new();
    let mut rest = document;
    while !rest.is_empty() {
        if let Some(index) = rest.iter().position(|b| *b == b'\n') {
            lines.push(parse_line(&rest[..index], true));
            rest = &rest[index + 1..];
        } else {
            lines.push(parse_line(rest, false));
            rest = &[];
        }
    }
    lines
}

/// The MAC input contribution of one line: kind byte, prefix, a NUL
/// separator, and the newline flag. Renaming a path changes the
/// prefix; reordering changes the sequence; both fail the MAC.
fn mac_line(mac_input: &mut Vec<u8>, line: &DocLine<'_>) {
    mac_input.push(u8::from(line.path.is_some()));
    mac_input.extend_from_slice(line.prefix);
    mac_input.push(0);
    mac_input.push(u8::from(line.newline));
}

/// The parsed header of a `signetstruct/1` object.
struct StructHeader<'a> {
    stanzas: Vec<&'a [u8]>,
    mac: [u8; 32],
    mac_input_end: usize,
    body_start: usize,
}

fn parse_header(object: &[u8]) -> Result<StructHeader<'_>> {
    let region = strip_magic(object, MAGIC_STRUCT)?;
    let region_start = MAGIC_STRUCT.len();
    let mut reader = signet_format::Reader::new(region)?;
    let mut suite_seen = false;
    let mut stanzas = None;
    let mut mac = None;
    let mut mac_input_end = 0_usize;
    let mut body_start = 0_usize;
    let mut consumed = 0_usize;
    while let Some((field_tag, value)) = reader.field()? {
        let field_len = 5 + value.len();
        match field_tag {
            tag::SUITE => {
                if value.len() != 1 {
                    return Err(Refusal::new(RefusalCode::FieldMalformed, "suite field"));
                }
                let _suite = Suite::from_byte(value[0], Suite::W1)?;
                suite_seen = true;
            }
            tag::STANZAS => stanzas = Some(unpack_stanzas(value)?),
            tag::HEADER_MAC => {
                mac = Some(
                    <[u8; 32]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "header mac"))?,
                );
                mac_input_end = region_start + consumed;
                body_start = region_start + consumed + field_len;
            }
            _ => {
                return Err(Refusal::new(
                    RefusalCode::FieldUnknown,
                    "struct header field",
                ));
            }
        }
        consumed += field_len;
        if field_tag == tag::HEADER_MAC {
            break;
        }
    }
    let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
    if !suite_seen {
        return Err(missing("struct suite"));
    }
    Ok(StructHeader {
        stanzas: stanzas.ok_or_else(|| missing("struct stanzas"))?,
        mac: mac.ok_or_else(|| missing("struct header mac"))?,
        mac_input_end,
        body_start,
    })
}

fn seal_value(cipher: &ChaCha20Poly1305, path: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    if value.len() > VALUE_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "structured value"));
    }
    let mut nonce = [0_u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    let sealed = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: value,
                aad: path,
            },
        )
        .map_err(|_| Refusal::new(RefusalCode::PayloadTagMismatch, "structured value seal"))?;
    let mut token = Vec::with_capacity(SEALED_PREFIX.len() + (NONCE_BYTES + sealed.len()) * 2);
    token.extend_from_slice(SEALED_PREFIX);
    let mut raw = Vec::with_capacity(NONCE_BYTES + sealed.len());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&sealed);
    token.extend_from_slice(signet_format::hex_encode(&raw).as_bytes());
    Ok(token)
}

fn open_value(cipher: &ChaCha20Poly1305, path: &[u8], token: &[u8]) -> Result<Vec<u8>> {
    let hex_part = &token[SEALED_PREFIX.len()..];
    if hex_part.len() % 2 != 0 || !hex_part.is_ascii() {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "sealed value encoding",
        ));
    }
    let hex_text = core::str::from_utf8(hex_part)
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "sealed value encoding"))?;
    let raw = signet_format::hex_decode(hex_text, hex_text.len() / 2)?;
    if raw.len() < NONCE_BYTES + TAG_BYTES {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "sealed value length",
        ));
    }
    let (nonce, sealed) = raw.split_at(NONCE_BYTES);
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: sealed,
                aad: path,
            },
        )
        .map_err(|_| Refusal::new(RefusalCode::PayloadTagMismatch, "structured value"))
}

/// Seal a structured document: the values at `secret_paths` are
/// encrypted in place; every other byte is preserved. The result is
/// a `signetstruct/1` object (header + body).
///
/// # Errors
/// `input_too_large` beyond the document bound; `field_missing` if a
/// named secret path does not occur in the document (fail-closed: a
/// typo must not silently leave a secret in plaintext);
/// `field_duplicate` for a repeated path; `field_malformed` for an
/// empty/oversized recipient set or a plain value that already
/// carries the sealed prefix.
pub fn seal_structured(
    document: &[u8],
    recipients: &[RecipientPublic],
    secret_paths: &[&str],
) -> Result<Vec<u8>> {
    if document.len() > PLAINTEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "document"));
    }
    if recipients.is_empty() || recipients.len() > RECIPIENTS_MAX {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "recipient set"));
    }
    let lines = parse_document(document);
    let mut seen_paths: Vec<&[u8]> = Vec::new();
    for line in &lines {
        if let Some(path) = line.path {
            if seen_paths.contains(&path) {
                return Err(Refusal::new(RefusalCode::FieldDuplicate, "document path"));
            }
            seen_paths.push(path);
            let is_secret = secret_paths.iter().any(|secret| secret.as_bytes() == path);
            if !is_secret && line.value.starts_with(SEALED_PREFIX) {
                return Err(Refusal::new(
                    RefusalCode::FieldMalformed,
                    "plain value carries the sealed prefix",
                ));
            }
        }
    }
    for secret in secret_paths {
        if !seen_paths.contains(&secret.as_bytes()) {
            return Err(Refusal::new(RefusalCode::FieldMissing, "secret path"));
        }
    }

    let mut file_key = Zeroizing::new([0_u8; FILE_KEY_BYTES]);
    OsRng.fill_bytes(file_key.as_mut());
    let cipher = ChaCha20Poly1305::new(file_key.as_ref().into());
    let mut stanzas = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        stanzas.push(signet_kem::wrap(&file_key, recipient)?);
    }

    let mut body = Vec::with_capacity(document.len());
    let mut mac_input_tail = Vec::new();
    for line in &lines {
        mac_line(&mut mac_input_tail, line);
        body.extend_from_slice(line.prefix);
        match line.path {
            Some(path) if secret_paths.iter().any(|secret| secret.as_bytes() == path) => {
                body.extend_from_slice(&seal_value(&cipher, path, line.value)?);
            }
            _ => body.extend_from_slice(line.value),
        }
        if line.newline {
            body.push(b'\n');
        }
    }

    let mut object = Vec::new();
    object.extend_from_slice(MAGIC_STRUCT);
    signet_format::write_field(&mut object, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(&mut object, tag::STANZAS, &pack_stanzas(&stanzas)?)?;
    let mut mac_input = object.clone();
    mac_input.extend_from_slice(&mac_input_tail);
    let mac = header_mac(&file_key, &mac_input);
    signet_format::write_field(&mut object, tag::HEADER_MAC, &mac)?;
    object.extend_from_slice(&body);
    Ok(object)
}

/// Open a `signetstruct/1` object, restoring the original document
/// byte-for-byte. Structure is verified (MAC) before any value is
/// decrypted; each sealed value is verified against its own path.
///
/// # Errors
/// `stanza_not_found` for a non-recipient; `header_mac_mismatch`
/// for any structural tampering (renamed path, reordered lines,
/// edited plain value); `payload_tag_mismatch` for a tampered or
/// transplanted sealed value.
pub fn open_structured(object: &[u8], keypair: &RecipientKeypair) -> Result<Vec<u8>> {
    let header = parse_header(object)?;
    let body = &object[header.body_start..];
    if body.len() > PLAINTEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "document body"));
    }
    let lines = parse_document(body);
    let mut mac_input = object[..header.mac_input_end].to_vec();
    for line in &lines {
        mac_line(&mut mac_input, line);
    }
    let mut file_key: Option<Zeroizing<[u8; FILE_KEY_BYTES]>> = None;
    for stanza in &header.stanzas {
        if let Ok(opened) = signet_kem::unwrap(stanza, keypair) {
            file_key = Some(opened);
            break;
        }
    }
    let file_key =
        file_key.ok_or_else(|| Refusal::new(RefusalCode::StanzaNotFound, "no stanza opens"))?;
    let expected_mac = header_mac(&file_key, &mac_input);
    if !constant_time_eq(&expected_mac, &header.mac) {
        return Err(Refusal::new(
            RefusalCode::HeaderMacMismatch,
            "struct header",
        ));
    }
    let cipher = ChaCha20Poly1305::new(file_key.as_ref().into());
    let mut out = Vec::with_capacity(body.len());
    for line in &lines {
        out.extend_from_slice(line.prefix);
        match line.path {
            Some(path) if line.value.starts_with(SEALED_PREFIX) => {
                out.extend_from_slice(&open_value(&cipher, path, line.value)?);
            }
            _ => out.extend_from_slice(line.value),
        }
        if line.newline {
            out.push(b'\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structured;

    const DOCUMENT: &[u8] = b"# repo secrets (test fixture)\n\
        service: signet-test\n\
        api.token = hunter2\n\
        db.password: correct horse battery staple\n\
        \n\
        plain.note = nothing secret here\n";

    fn sealed_fixture() -> (RecipientKeypair, Vec<u8>) {
        let keypair = RecipientKeypair::generate();
        let sealed = structured::seal_structured(
            DOCUMENT,
            &[keypair.public().clone()],
            &["api.token", "db.password"],
        )
        .expect("seal structured");
        (keypair, sealed)
    }

    #[test]
    fn structured_round_trip_is_byte_exact() {
        let (keypair, sealed) = sealed_fixture();
        assert!(sealed.starts_with(MAGIC_STRUCT));
        let opened = structured::open_structured(&sealed, &keypair).expect("open structured");
        assert_eq!(opened, DOCUMENT);
    }

    #[test]
    fn structured_keys_stay_readable_values_do_not() {
        let (_keypair, sealed) = sealed_fixture();
        let body = &sealed[parse_header(&sealed).expect("parse").body_start..];
        let text = String::from_utf8_lossy(body);
        assert!(
            text.contains("api.token = signet1:"),
            "sealed in place: {text}"
        );
        assert!(
            text.contains("db.password: signet1:"),
            "sealed in place: {text}"
        );
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("correct horse"));
        assert!(text.contains("plain.note = nothing secret here"));
        assert!(text.contains("# repo secrets (test fixture)"));
    }

    #[test]
    fn structured_transplanted_value_is_refused() {
        // Move db.password's sealed token onto api.token's line:
        // the structure (paths, prefixes) is unchanged, so the MAC
        // passes — the value's own AAD (its path) refuses it.
        let (keypair, sealed) = sealed_fixture();
        let header = parse_header(&sealed).expect("parse");
        let body = &sealed[header.body_start..];
        let mut lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
        let token_of = |line: &[u8]| -> Vec<u8> {
            let start = line
                .windows(SEALED_PREFIX.len())
                .position(|w| w == SEALED_PREFIX)
                .expect("sealed token");
            line[start..].to_vec()
        };
        let token_a = token_of(lines[2]);
        let token_b = token_of(lines[3]);
        let swap = |line: &[u8], token: &[u8]| -> Vec<u8> {
            let start = line
                .windows(SEALED_PREFIX.len())
                .position(|w| w == SEALED_PREFIX)
                .expect("sealed token");
            let mut out = line[..start].to_vec();
            out.extend_from_slice(token);
            out
        };
        let new_line2 = swap(lines[2], &token_b);
        let new_line3 = swap(lines[3], &token_a);
        lines[2] = &new_line2;
        lines[3] = &new_line3;
        let mut tampered = sealed[..header.body_start].to_vec();
        for (index, line) in lines.iter().enumerate() {
            tampered.extend_from_slice(line);
            if index + 1 < lines.len() {
                tampered.push(b'\n');
            }
        }
        let err = structured::open_structured(&tampered, &keypair)
            .expect_err("transplanted value refused");
        assert_eq!(err.code, RefusalCode::PayloadTagMismatch);
        let _ = token_a;
    }

    #[test]
    fn structured_renamed_path_fails_the_mac() {
        let (keypair, sealed) = sealed_fixture();
        let mut tampered = sealed.clone();
        let pos = tampered
            .windows(b"api.token".len())
            .position(|w| w == b"api.token")
            .expect("path present in body");
        tampered[pos] = b'x';
        let err =
            structured::open_structured(&tampered, &keypair).expect_err("renamed path refused");
        assert_eq!(err.code, RefusalCode::HeaderMacMismatch);
    }

    #[test]
    fn structured_tampered_value_is_refused() {
        let (keypair, sealed) = sealed_fixture();
        let mut tampered = sealed.clone();
        // Flip the last hex character of the first sealed token to a
        // different hex character: encoding stays valid, tag fails.
        let start = tampered
            .windows(SEALED_PREFIX.len())
            .position(|w| w == SEALED_PREFIX)
            .expect("token present");
        let mut index = start + SEALED_PREFIX.len();
        while index < tampered.len() && tampered[index].is_ascii_hexdigit() {
            index += 1;
        }
        let last = index - 1;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        let err =
            structured::open_structured(&tampered, &keypair).expect_err("tampered value refused");
        assert_eq!(err.code, RefusalCode::PayloadTagMismatch);
    }

    #[test]
    fn structured_missing_secret_path_is_refused_at_seal() {
        // Fail-closed: naming a path the document does not contain
        // must refuse, never silently seal less than asked.
        let keypair = RecipientKeypair::generate();
        let err = structured::seal_structured(
            DOCUMENT,
            &[keypair.public().clone()],
            &["api.token", "no.such.path"],
        )
        .expect_err("missing secret path refused");
        assert_eq!(err.code, RefusalCode::FieldMissing);
    }

    #[test]
    fn structured_non_recipient_is_refused() {
        let (_keypair, sealed) = sealed_fixture();
        let stranger = RecipientKeypair::generate();
        let err =
            structured::open_structured(&sealed, &stranger).expect_err("non-recipient refused");
        assert_eq!(err.code, RefusalCode::StanzaNotFound);
    }
}
