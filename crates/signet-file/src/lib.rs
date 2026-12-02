//! Signet envelope file encryption: `signetfile/1` (determination §4.3).
//!
//! Seal: a random 256-bit file key encrypts the payload under a
//! STREAM-style chunked ChaCha20-Poly1305 construction (64 KiB chunks,
//! counter nonce, last-chunk flag — the age mechanism, §2.1). The file
//! key is wrapped independently per recipient in stanzas from
//! `signet-kem`. The whole header — recipient set included — is
//! authenticated with HMAC-SHA-256 keyed from the file key, so the
//! access list itself cannot be tampered with or silently extended.
//!
//! Open: trial-unwrap each stanza (bounded by `RECIPIENTS_MAX`); the
//! first stanza that opens yields the file key, which must then verify
//! the header MAC before a single payload byte is decrypted. Seal never
//! compresses, never signs, and never touches a network (§4.3.6).

#![forbid(unsafe_code)]

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use signet_format::{MAGIC_FILE, Refusal, RefusalCode, Result, Suite, strip_magic};
use signet_kem::{FILE_KEY_BYTES, RecipientKeypair, RecipientPublic};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Payload chunk size in bytes (the STREAM construction's chunk).
pub const CHUNK_BYTES: usize = 64 * 1024;
/// AEAD tag appended to each chunk.
const TAG_BYTES: usize = 16;
/// Largest recipient set on one file.
pub const RECIPIENTS_MAX: usize = 32;
/// Largest plaintext this in-memory seal/open handles, in bytes.
/// (Disk-streaming sealing is a later tranche; the chunk format is
/// already the streaming format, so the bound is an API bound, not a
/// format bound.)
pub const PLAINTEXT_BYTES_MAX: usize = 1 << 26; // 64 MiB
/// Largest chunk counter — bounds payload size in the format itself.
const CHUNK_COUNTER_MAX: u32 = 1 << 20;

/// Header field tags. Order is fixed; the MAC field is last and is
/// computed over every preceding byte of the object (magic included).
mod tag {
    pub const SUITE: u8 = 1;
    pub const STANZAS: u8 = 2; // one field holding the packed stanza set
    pub const STREAM_NONCE: u8 = 3;
    pub const HEADER_MAC: u8 = 4;
}

// NOTE on framing: the generic signet-format Reader refuses duplicate
// tags, but a file header legitimately carries N stanzas. The header
// therefore stores the stanza *count* and each stanza's length inside
// one STANZAS field — see `pack_stanzas`. Strictness is preserved: the
// packed region is itself parsed with counted, length-checked reads.

/// Pack the stanza set into one field value: `count: u32` then, per
/// stanza, `len: u32` + bytes. All lengths are checked on unpack.
fn pack_stanzas(stanzas: &[Vec<u8>]) -> Result<Vec<u8>> {
    let count = u32::try_from(stanzas.len())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "stanza count"))?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for stanza in stanzas {
        let len = u32::try_from(stanza.len())
            .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "stanza length"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(stanza);
    }
    Ok(out)
}

fn unpack_stanzas(packed: &[u8]) -> Result<Vec<&[u8]>> {
    let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
    if packed.len() < 4 {
        return Err(malformed("stanza region"));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if count == 0 || count > RECIPIENTS_MAX {
        return Err(malformed("stanza count"));
    }
    let mut stanzas = Vec::with_capacity(count);
    let mut offset = 4_usize;
    for _ in 0..count {
        if packed.len() - offset < 4 {
            return Err(Refusal::new(RefusalCode::ParseTruncated, "stanza length"));
        }
        let len = u32::from_le_bytes([
            packed[offset],
            packed[offset + 1],
            packed[offset + 2],
            packed[offset + 3],
        ]) as usize;
        offset += 4;
        if len > signet_format::FIELD_BYTES_MAX || packed.len() - offset < len {
            return Err(Refusal::new(RefusalCode::ParseTruncated, "stanza body"));
        }
        stanzas.push(&packed[offset..offset + len]);
        offset += len;
    }
    if offset != packed.len() {
        return Err(Refusal::new(
            RefusalCode::ParseTrailingBytes,
            "stanza region tail",
        ));
    }
    Ok(stanzas)
}

/// HMAC-SHA-256 keyed from the file key over the header bytes.
fn header_mac(file_key: &[u8; FILE_KEY_BYTES], header_bytes: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(file_key).expect("HMAC accepts a 32-byte key");
    mac.update(header_bytes);
    let digest = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// The per-chunk nonce: the first 8 bytes of the 16-byte stream nonce
/// as a random prefix, then the chunk counter big-endian with the
/// last-chunk flag in the top bit of the final byte (the age STREAM
/// nonce discipline, §2.1, folded to ChaCha20-Poly1305's 12-byte nonce).
fn chunk_nonce(stream_nonce: &[u8; 16], counter: u32, last: bool) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..8].copy_from_slice(&stream_nonce[..8]);
    let mut counter_bits = counter;
    if last {
        counter_bits |= 0x8000_0000;
    }
    nonce[8..12].copy_from_slice(&counter_bits.to_be_bytes());
    nonce
}

/// Seal `plaintext` to `recipients`, producing a `signetfile/1` object.
///
/// # Errors
/// `input_too_large` if the plaintext exceeds `PLAINTEXT_BYTES_MAX`;
/// `field_malformed` if the recipient set is empty or over
/// `RECIPIENTS_MAX`, or a recipient key fails validation.
pub fn seal(plaintext: &[u8], recipients: &[RecipientPublic]) -> Result<Vec<u8>> {
    if plaintext.len() > PLAINTEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "plaintext"));
    }
    if recipients.is_empty() || recipients.len() > RECIPIENTS_MAX {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "recipient set"));
    }
    let mut file_key = Zeroizing::new([0_u8; FILE_KEY_BYTES]);
    OsRng.fill_bytes(file_key.as_mut());
    let mut stream_nonce = [0_u8; 16];
    OsRng.fill_bytes(&mut stream_nonce);

    let mut stanzas = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        stanzas.push(signet_kem::wrap(&file_key, recipient)?);
    }

    let mut object = Vec::new();
    object.extend_from_slice(MAGIC_FILE);
    signet_format::write_field(&mut object, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(&mut object, tag::STANZAS, &pack_stanzas(&stanzas)?)?;
    signet_format::write_field(&mut object, tag::STREAM_NONCE, &stream_nonce)?;
    let mac = header_mac(&file_key, &object);
    signet_format::write_field(&mut object, tag::HEADER_MAC, &mac)?;

    encrypt_payload(&mut object, &file_key, &stream_nonce, plaintext)?;
    Ok(object)
}

fn encrypt_payload(
    object: &mut Vec<u8>,
    file_key: &[u8; FILE_KEY_BYTES],
    stream_nonce: &[u8; 16],
    plaintext: &[u8],
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(file_key.into());
    let chunk_total = plaintext.len().div_ceil(CHUNK_BYTES).max(1);
    if chunk_total > CHUNK_COUNTER_MAX as usize {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "chunk count"));
    }
    for index in 0..chunk_total {
        let start = index * CHUNK_BYTES;
        let end = core::cmp::min(start + CHUNK_BYTES, plaintext.len());
        let last = index == chunk_total - 1;
        let counter = u32::try_from(index)
            .map_err(|_| Refusal::new(RefusalCode::InputTooLarge, "chunk counter"))?;
        let nonce = chunk_nonce(stream_nonce, counter, last);
        let sealed = cipher
            .encrypt((&nonce).into(), &plaintext[start..end])
            .map_err(|_| Refusal::new(RefusalCode::PayloadTagMismatch, "chunk seal"))?;
        object.extend_from_slice(&sealed);
    }
    Ok(())
}

/// The parsed header of a `signetfile/1` object.
struct Header<'a> {
    stanzas: Vec<&'a [u8]>,
    stream_nonce: [u8; 16],
    mac: [u8; 32],
    /// Byte offset where the payload starts (just past the MAC field).
    payload_start: usize,
    /// Byte offset where the MAC's input ends (the start of the MAC
    /// field): the MAC covers `object[..mac_input_end]`.
    mac_input_end: usize,
}

fn parse_header(object: &[u8]) -> Result<Header<'_>> {
    let region = strip_magic(object, MAGIC_FILE)?;
    let region_start = MAGIC_FILE.len();
    let mut reader = signet_format::Reader::new(region)?;
    let mut suite_seen = false;
    let mut stanzas = None;
    let mut stream_nonce = None;
    let mut mac = None;
    let mut mac_input_end = 0_usize;
    let mut payload_start = 0_usize;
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
            tag::STREAM_NONCE => {
                stream_nonce = Some(
                    <[u8; 16]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "stream nonce"))?,
                );
            }
            tag::HEADER_MAC => {
                mac = Some(
                    <[u8; 32]>::try_from(value)
                        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "header mac"))?,
                );
                mac_input_end = region_start + consumed;
                payload_start = region_start + consumed + field_len;
            }
            _ => return Err(Refusal::new(RefusalCode::FieldUnknown, "file header field")),
        }
        consumed += field_len;
        if field_tag == tag::HEADER_MAC {
            break;
        }
    }
    let missing = |what| Refusal::new(RefusalCode::FieldMissing, what);
    if !suite_seen {
        return Err(missing("file suite"));
    }
    Ok(Header {
        stanzas: stanzas.ok_or_else(|| missing("file stanzas"))?,
        stream_nonce: stream_nonce.ok_or_else(|| missing("file stream nonce"))?,
        mac: mac.ok_or_else(|| missing("file header mac"))?,
        payload_start,
        mac_input_end,
    })
}

/// Open a `signetfile/1` object with a recipient keypair.
///
/// Order of checks is deliberate: stanza unwrap → header MAC → payload.
/// A tampered recipient list fails at the MAC even if a stanza opened;
/// a tampered stanza fails at unwrap; a tampered payload fails at its
/// chunk tag. No plaintext is produced until every check has passed
/// for the bytes actually presented.
///
/// # Errors
/// `stanza_not_found` if no stanza opens for this keypair;
/// `header_mac_mismatch` if the header was altered;
/// `payload_tag_mismatch` / `payload_truncated` for payload attacks
/// (bit flips, chunk swaps, truncation, extension).
pub fn open(object: &[u8], keypair: &RecipientKeypair) -> Result<Vec<u8>> {
    let header = parse_header(object)?;
    let mut file_key: Option<Zeroizing<[u8; FILE_KEY_BYTES]>> = None;
    for stanza in &header.stanzas {
        if let Ok(opened) = signet_kem::unwrap(stanza, keypair) {
            file_key = Some(opened);
            break;
        }
    }
    let file_key =
        file_key.ok_or_else(|| Refusal::new(RefusalCode::StanzaNotFound, "no stanza opens"))?;
    let expected_mac = header_mac(&file_key, &object[..header.mac_input_end]);
    if !constant_time_eq(&expected_mac, &header.mac) {
        return Err(Refusal::new(RefusalCode::HeaderMacMismatch, "file header"));
    }
    decrypt_payload(
        &object[header.payload_start..],
        &file_key,
        &header.stream_nonce,
    )
}

fn decrypt_payload(
    payload: &[u8],
    file_key: &[u8; FILE_KEY_BYTES],
    stream_nonce: &[u8; 16],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(file_key.into());
    let sealed_chunk = CHUNK_BYTES + TAG_BYTES;
    let mut plaintext = Vec::new();
    let mut offset = 0_usize;
    let mut counter: u32 = 0;
    loop {
        let remaining = payload.len() - offset;
        if remaining == 0 {
            // Ended exactly on a chunk boundary without ever seeing the
            // last-chunk flag: truncated (or empty) payload.
            return Err(Refusal::new(RefusalCode::PayloadTruncated, "payload end"));
        }
        let last = remaining <= sealed_chunk;
        let take = if last { remaining } else { sealed_chunk };
        if take < TAG_BYTES {
            return Err(Refusal::new(RefusalCode::PayloadTruncated, "chunk tag"));
        }
        let nonce = chunk_nonce(stream_nonce, counter, last);
        let opened = cipher
            .decrypt((&nonce).into(), &payload[offset..offset + take])
            .map_err(|_| Refusal::new(RefusalCode::PayloadTagMismatch, "chunk open"))?;
        plaintext.extend_from_slice(&opened);
        offset += take;
        if last {
            break;
        }
        counter = counter
            .checked_add(1)
            .ok_or(Refusal::new(RefusalCode::InputTooLarge, "chunk counter"))?;
        if counter > CHUNK_COUNTER_MAX {
            return Err(Refusal::new(RefusalCode::InputTooLarge, "chunk counter"));
        }
    }
    if plaintext.len() > PLAINTEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "plaintext out"));
    }
    Ok(plaintext)
}

/// Constant-time equality for MAC comparison (lengths are fixed here;
/// the loop never short-circuits on content).
fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plaintext_pattern(bytes: usize) -> Vec<u8> {
        (0..bytes)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect()
    }

    #[test]
    fn round_trip_empty() {
        let keypair = RecipientKeypair::generate();
        let sealed = seal(b"", &[keypair.public().clone()]).expect("seal");
        let opened = open(&sealed, &keypair).expect("open");
        assert_eq!(opened, Vec::<u8>::new());
    }

    #[test]
    fn round_trip_small() {
        let keypair = RecipientKeypair::generate();
        let sealed = seal(b"hello signet", &[keypair.public().clone()]).expect("seal");
        assert!(sealed.starts_with(MAGIC_FILE));
        let opened = open(&sealed, &keypair).expect("open");
        assert_eq!(opened, b"hello signet");
    }

    #[test]
    fn round_trip_multi_chunk() {
        let keypair = RecipientKeypair::generate();
        let plaintext = plaintext_pattern(CHUNK_BYTES * 2 + 12345);
        let sealed = seal(&plaintext, &[keypair.public().clone()]).expect("seal");
        let opened = open(&sealed, &keypair).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn round_trip_exact_chunk_boundary() {
        let keypair = RecipientKeypair::generate();
        let plaintext = plaintext_pattern(CHUNK_BYTES);
        let sealed = seal(&plaintext, &[keypair.public().clone()]).expect("seal");
        let opened = open(&sealed, &keypair).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn either_recipient_opens() {
        let alice = RecipientKeypair::generate();
        let bob = RecipientKeypair::generate();
        let sealed =
            seal(b"shared", &[alice.public().clone(), bob.public().clone()]).expect("seal");
        assert_eq!(open(&sealed, &alice).expect("alice opens"), b"shared");
        assert_eq!(open(&sealed, &bob).expect("bob opens"), b"shared");
    }

    #[test]
    fn non_recipient_is_refused() {
        let alice = RecipientKeypair::generate();
        let mallory = RecipientKeypair::generate();
        let sealed = seal(b"for alice", &[alice.public().clone()]).expect("seal");
        let err = open(&sealed, &mallory).expect_err("non-recipient refused");
        assert_eq!(err.code, RefusalCode::StanzaNotFound);
    }

    #[test]
    fn tampered_stream_nonce_fails_header_mac() {
        // The stream nonce lives in the MAC'd header but outside every
        // stanza: flipping it leaves the stanza openable, so the
        // refusal must come from the header MAC — the access-list
        // integrity control.
        let keypair = RecipientKeypair::generate();
        let sealed = seal(b"mac check", &[keypair.public().clone()]).expect("seal");
        let header = parse_header(&sealed).expect("parse");
        let mut tampered = sealed.clone();
        // Flip the last byte before the MAC field's framing: that is
        // inside the stream-nonce field value.
        let mac_field_start = header.mac_input_end;
        tampered[mac_field_start - 1] ^= 0x01;
        let err = open(&tampered, &keypair).expect_err("tampered header refused");
        assert_eq!(err.code, RefusalCode::HeaderMacMismatch);
    }

    #[test]
    fn tampered_payload_byte_is_refused() {
        let keypair = RecipientKeypair::generate();
        let sealed = seal(b"payload check", &[keypair.public().clone()]).expect("seal");
        let header = parse_header(&sealed).expect("parse");
        let mut tampered = sealed.clone();
        tampered[header.payload_start] ^= 0x01;
        let err = open(&tampered, &keypair).expect_err("tampered payload refused");
        assert_eq!(err.code, RefusalCode::PayloadTagMismatch);
    }

    #[test]
    fn truncated_payload_is_refused() {
        let keypair = RecipientKeypair::generate();
        let plaintext = plaintext_pattern(CHUNK_BYTES + 100);
        let sealed = seal(&plaintext, &[keypair.public().clone()]).expect("seal");
        let cut = sealed.len() - (CHUNK_BYTES / 2);
        let err = open(&sealed[..cut], &keypair).expect_err("truncation refused");
        assert!(matches!(
            err.code,
            RefusalCode::PayloadTagMismatch | RefusalCode::PayloadTruncated
        ));
    }

    #[test]
    fn swapped_chunks_are_refused() {
        let keypair = RecipientKeypair::generate();
        let plaintext = plaintext_pattern(CHUNK_BYTES * 2);
        let sealed = seal(&plaintext, &[keypair.public().clone()]).expect("seal");
        let header = parse_header(&sealed).expect("parse");
        let sealed_chunk = CHUNK_BYTES + TAG_BYTES;
        let mut tampered = sealed.clone();
        let first = header.payload_start;
        let second = first + sealed_chunk;
        let chunk0 = tampered[first..second].to_vec();
        let chunk1 = tampered[second..second + sealed_chunk].to_vec();
        tampered[first..second].copy_from_slice(&chunk1);
        tampered[second..second + sealed_chunk].copy_from_slice(&chunk0);
        let err = open(&tampered, &keypair).expect_err("chunk swap refused");
        assert_eq!(err.code, RefusalCode::PayloadTagMismatch);
    }

    #[test]
    fn extended_payload_is_refused() {
        let keypair = RecipientKeypair::generate();
        let sealed = seal(b"short", &[keypair.public().clone()]).expect("seal");
        let mut extended = sealed.clone();
        extended.extend_from_slice(&[0xaa_u8; 8]);
        let err = open(&extended, &keypair).expect_err("extension refused");
        assert!(matches!(
            err.code,
            RefusalCode::PayloadTagMismatch | RefusalCode::PayloadTruncated
        ));
    }

    #[test]
    fn empty_recipient_set_is_refused() {
        let err = seal(b"x", &[]).expect_err("no recipients refused");
        assert_eq!(err.code, RefusalCode::FieldMalformed);
    }

    #[test]
    fn chacha20poly1305_matches_rfc8439_vector() {
        // RFC 8439 §A.5 AEAD test vector (first block + tag check via
        // full decrypt of the RFC ciphertext).
        use signet_format::hex_decode;
        let key = hex_decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            32,
        )
        .expect("key");
        let nonce = hex_decode("070000004041424344454647", 12).expect("nonce");
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7", 12).expect("aad");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could \
                          offer you only one tip for the future, sunscreen would be it.";
        let cipher = ChaCha20Poly1305::new(key.as_slice().into());
        let sealed = cipher
            .encrypt(
                nonce.as_slice().into(),
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .expect("seal");
        let tag = &sealed[sealed.len() - TAG_BYTES..];
        assert_eq!(
            signet_format::hex_encode(tag),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        let opened = cipher
            .decrypt(
                nonce.as_slice().into(),
                chacha20poly1305::aead::Payload {
                    msg: &sealed,
                    aad: &aad,
                },
            )
            .expect("open");
        assert_eq!(opened, plaintext);
    }
}
