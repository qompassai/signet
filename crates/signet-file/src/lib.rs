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
//!
//! Tranche 2 adds, per §4.3.3–§4.3.5:
//!
//! - **Key groups.** [`seal_grouped`] Shamir-splits the file key
//!   across named groups (via `signet-threshold`, under the sharks
//!   audit's conditions); each group's share is wrapped to that
//!   group's recipients as stanzas. Opening needs shares from at
//!   least the group threshold of groups, and the recovered key is
//!   trusted only after the header MAC verifies (audit C5).
//! - **Rotation.** [`rewrap`] / [`rewrap_grouped`] re-wrap the same
//!   file key to a new recipient set — payload bytes untouched, the
//!   dealing unchanged (audit C2). [`rotate`] / [`rotate_grouped`]
//!   are the distinct full rotation: a fresh file key (and, for
//!   grouped files, a fresh dealing of *that new key*) and a
//!   re-encrypted payload, for suspected file-key compromise.
//! - **Structured mode.** The [`structured`] module: value-level
//!   encryption for path-addressed documents, each sealed value
//!   bound to its key path as AAD.

#![forbid(unsafe_code)]

pub mod structured;

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use signet_format::{
    MAGIC_FILE, Refusal, RefusalCode, Result, Suite, check_text, strip_magic, text_from_field,
};
use signet_kem::{FILE_KEY_BYTES, RecipientKeypair, RecipientPublic};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Payload chunk size in bytes (the STREAM construction's chunk).
pub const CHUNK_BYTES: usize = 64 * 1024;
/// AEAD tag appended to each chunk.
const TAG_BYTES: usize = 16;
/// Largest recipient set on one file.
pub const RECIPIENTS_MAX: usize = 32;
/// Largest key-group count on one grouped file.
pub const GROUPS_MAX: usize = 16;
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
    pub const GROUPS: u8 = 5; // one field holding the packed key-group set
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

/// One key group at seal time: a name and the recipients whose
/// stanzas will carry this group's share of the file key (§4.3.3).
/// Any one recipient in the group can recover the group's share;
/// opening the file needs shares from at least the group threshold
/// of the file's groups.
#[derive(Debug, Clone)]
pub struct GroupSpec {
    /// Group name, e.g. `owner` or `recovery` (checked text).
    pub name: String,
    /// Recipients the group's share is wrapped to.
    pub recipients: Vec<RecipientPublic>,
}

/// One key group as parsed from a header.
struct GroupHeader<'a> {
    name: String,
    share_x: u8,
    stanzas: Vec<&'a [u8]>,
}

/// The parsed key-group region of a grouped file's header.
struct GroupsHeader<'a> {
    group_threshold: u8,
    groups: Vec<GroupHeader<'a>>,
}

/// Pack the group region into one field value: `threshold: u8`,
/// `count: u32`, then per group `name_len: u32` + name, `share_x: u8`,
/// `stanza_count: u32`, and per stanza `len: u32` + bytes. The share's
/// y bytes never appear here — they exist only inside the stanzas
/// (audit C5).
fn pack_groups(group_threshold: u8, groups: &[(String, u8, Vec<Vec<u8>>)]) -> Result<Vec<u8>> {
    let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
    let mut out = Vec::new();
    out.push(group_threshold);
    let count = u32::try_from(groups.len()).map_err(|_| malformed("group count"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for (name, share_x, stanzas) in groups {
        let name_len = u32::try_from(name.len()).map_err(|_| malformed("group name length"))?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(*share_x);
        let stanza_count =
            u32::try_from(stanzas.len()).map_err(|_| malformed("group stanza count"))?;
        out.extend_from_slice(&stanza_count.to_le_bytes());
        for stanza in stanzas {
            let len = u32::try_from(stanza.len()).map_err(|_| malformed("group stanza length"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(stanza);
        }
    }
    Ok(out)
}

fn unpack_groups(packed: &[u8]) -> Result<GroupsHeader<'_>> {
    let malformed = |what| Refusal::new(RefusalCode::FieldMalformed, what);
    let truncated = |what| Refusal::new(RefusalCode::ParseTruncated, what);
    if packed.len() < 5 {
        return Err(malformed("group region"));
    }
    let group_threshold = packed[0];
    let count = u32::from_le_bytes([packed[1], packed[2], packed[3], packed[4]]) as usize;
    if count == 0 || count > GROUPS_MAX {
        return Err(malformed("group count"));
    }
    // A forged header is refused here by name, before the MAC check
    // that would also catch it (audit C3 at the file layer).
    signet_threshold::check_threshold(
        group_threshold,
        u8::try_from(count).map_err(|_| malformed("group count"))?,
    )?;
    let mut groups = Vec::with_capacity(count);
    let mut offset = 5_usize;
    let take_u32 = |offset: &mut usize| -> Result<usize> {
        if packed.len() - *offset < 4 {
            return Err(truncated("group region length"));
        }
        let value = u32::from_le_bytes([
            packed[*offset],
            packed[*offset + 1],
            packed[*offset + 2],
            packed[*offset + 3],
        ]) as usize;
        *offset += 4;
        Ok(value)
    };
    for _ in 0..count {
        let name_len = take_u32(&mut offset)?;
        if packed.len() - offset < name_len {
            return Err(truncated("group name"));
        }
        let name = text_from_field(&packed[offset..offset + name_len], "group name")?.to_string();
        offset += name_len;
        if groups
            .iter()
            .any(|group: &GroupHeader<'_>| group.name == name)
        {
            return Err(malformed("duplicate group name"));
        }
        if packed.len() - offset < 1 {
            return Err(truncated("group share x"));
        }
        let share_x = packed[offset];
        offset += 1;
        if share_x == 0 {
            return Err(malformed("group share x"));
        }
        let stanza_count = take_u32(&mut offset)?;
        if stanza_count == 0 || stanza_count > RECIPIENTS_MAX {
            return Err(malformed("group stanza count"));
        }
        let mut stanzas = Vec::with_capacity(stanza_count);
        for _ in 0..stanza_count {
            let len = take_u32(&mut offset)?;
            if len > signet_format::FIELD_BYTES_MAX || packed.len() - offset < len {
                return Err(truncated("group stanza body"));
            }
            stanzas.push(&packed[offset..offset + len]);
            offset += len;
        }
        groups.push(GroupHeader {
            name,
            share_x,
            stanzas,
        });
    }
    if offset != packed.len() {
        return Err(Refusal::new(
            RefusalCode::ParseTrailingBytes,
            "group region tail",
        ));
    }
    Ok(GroupsHeader {
        group_threshold,
        groups,
    })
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
    assemble_object(
        &file_key,
        &stream_nonce,
        tag::STANZAS,
        &pack_stanzas(&stanzas)?,
        plaintext,
    )
}

/// Seal `plaintext` to key groups (§4.3.3): the file key is
/// Shamir-split across `groups` (one dealing, at creation — audit
/// C2), and each group's share is wrapped to that group's recipients.
/// Opening requires shares from at least `group_threshold` groups.
///
/// # Errors
/// The `seal` refusals, plus: `threshold_invalid` for a group
/// threshold below 2 or above the group count (audit C3);
/// `field_malformed` for an empty/oversized group set, a bad group
/// name, or a group with no recipients.
pub fn seal_grouped(
    plaintext: &[u8],
    groups: &[GroupSpec],
    group_threshold: u8,
) -> Result<Vec<u8>> {
    if plaintext.len() > PLAINTEXT_BYTES_MAX {
        return Err(Refusal::new(RefusalCode::InputTooLarge, "plaintext"));
    }
    if groups.is_empty() || groups.len() > GROUPS_MAX {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "group set"));
    }
    let group_count = u8::try_from(groups.len())
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "group count"))?;
    signet_threshold::check_threshold(group_threshold, group_count)?;
    for (index, group) in groups.iter().enumerate() {
        check_text(&group.name, "group name")?;
        if groups[..index]
            .iter()
            .any(|earlier| earlier.name == group.name)
        {
            return Err(Refusal::new(RefusalCode::FieldMalformed, "group name"));
        }
        if group.recipients.is_empty() || group.recipients.len() > RECIPIENTS_MAX {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "group recipient set",
            ));
        }
    }
    let mut file_key = Zeroizing::new([0_u8; FILE_KEY_BYTES]);
    OsRng.fill_bytes(file_key.as_mut());
    let mut stream_nonce = [0_u8; 16];
    OsRng.fill_bytes(&mut stream_nonce);

    // The one dealing of this file key (C2). Rewrap never re-deals;
    // only rotate deals, and it deals a *new* key.
    let shares = signet_threshold::split(file_key.as_ref(), group_threshold, group_count)?;
    let mut packed_groups = Vec::with_capacity(groups.len());
    for (group, share) in groups.iter().zip(shares.iter()) {
        let share_x = signet_threshold::share_x(share)?;
        let share_y: &[u8; FILE_KEY_BYTES] = share[1..]
            .try_into()
            .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "group share length"))?;
        let mut stanzas = Vec::with_capacity(group.recipients.len());
        for recipient in &group.recipients {
            stanzas.push(signet_kem::wrap(share_y, recipient)?);
        }
        packed_groups.push((group.name.clone(), share_x, stanzas));
    }
    assemble_object(
        &file_key,
        &stream_nonce,
        tag::GROUPS,
        &pack_groups(group_threshold, &packed_groups)?,
        plaintext,
    )
}

/// Assemble a `signetfile/1` object from its parts: suite, the
/// recipient region (stanzas or groups), stream nonce, header MAC,
/// then the STREAM payload.
fn assemble_object(
    file_key: &[u8; FILE_KEY_BYTES],
    stream_nonce: &[u8; 16],
    region_tag: u8,
    region_value: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut object = Vec::new();
    object.extend_from_slice(MAGIC_FILE);
    signet_format::write_field(&mut object, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(&mut object, region_tag, region_value)?;
    signet_format::write_field(&mut object, tag::STREAM_NONCE, stream_nonce)?;
    let mac = header_mac(file_key, &object);
    signet_format::write_field(&mut object, tag::HEADER_MAC, &mac)?;
    encrypt_payload(&mut object, file_key, stream_nonce, plaintext)?;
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

/// The recipient region of a header: either a plain stanza set or a
/// key-group set — exactly one, never both, never neither.
enum RecipientRegion<'a> {
    Stanzas(Vec<&'a [u8]>),
    Groups(GroupsHeader<'a>),
}

/// The parsed header of a `signetfile/1` object.
struct Header<'a> {
    region: RecipientRegion<'a>,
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
    let mut groups = None;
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
            tag::GROUPS => groups = Some(unpack_groups(value)?),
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
    let region = match (stanzas, groups) {
        (Some(stanzas), None) => RecipientRegion::Stanzas(stanzas),
        (None, Some(groups)) => RecipientRegion::Groups(groups),
        (Some(_), Some(_)) => {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "both recipient regions",
            ));
        }
        (None, None) => return Err(missing("file recipients")),
    };
    Ok(Header {
        region,
        stream_nonce: stream_nonce.ok_or_else(|| missing("file stream nonce"))?,
        mac: mac.ok_or_else(|| missing("file header mac"))?,
        payload_start,
        mac_input_end,
    })
}

/// Recover the file key from a parsed header using the presented
/// keypairs. For a grouped header this runs the threshold recovery:
/// one share per satisfied group, then `signet-threshold` recovery
/// with its full hygiene battery. The recovered key is **not yet
/// trusted** — callers must verify the header MAC with it before any
/// use (audit C5: reconstruction is verified by use).
fn unwrap_file_key(
    header: &Header<'_>,
    keypairs: &[&RecipientKeypair],
) -> Result<Zeroizing<[u8; FILE_KEY_BYTES]>> {
    match &header.region {
        RecipientRegion::Stanzas(stanzas) => {
            for stanza in stanzas {
                for keypair in keypairs {
                    if let Ok(opened) = signet_kem::unwrap(stanza, keypair) {
                        return Ok(opened);
                    }
                }
            }
            Err(Refusal::new(RefusalCode::StanzaNotFound, "no stanza opens"))
        }
        RecipientRegion::Groups(groups) => {
            let mut shares: Vec<Vec<u8>> = Vec::with_capacity(groups.groups.len());
            for group in &groups.groups {
                'group: for stanza in &group.stanzas {
                    for keypair in keypairs {
                        if let Ok(share_y) = signet_kem::unwrap(stanza, keypair) {
                            let mut share = Vec::with_capacity(1 + FILE_KEY_BYTES);
                            share.push(group.share_x);
                            share.extend_from_slice(share_y.as_ref());
                            shares.push(share);
                            break 'group;
                        }
                    }
                }
            }
            if shares.len() < groups.group_threshold as usize {
                return Err(Refusal::new(
                    RefusalCode::GroupThresholdUnmet,
                    "satisfied group count",
                ));
            }
            let refs: Vec<&[u8]> = shares.iter().map(Vec::as_slice).collect();
            let recovered = signet_threshold::recover(&refs, groups.group_threshold)?;
            let file_key: [u8; FILE_KEY_BYTES] = recovered
                .as_slice()
                .try_into()
                .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "recovered key length"))?;
            Ok(Zeroizing::new(file_key))
        }
    }
}

/// Verify the header MAC against a recovered file key (audit C5's
/// verification step, shared by open and both rotation paths).
fn verify_header_mac(
    object: &[u8],
    header: &Header<'_>,
    file_key: &[u8; FILE_KEY_BYTES],
) -> Result<()> {
    let expected_mac = header_mac(file_key, &object[..header.mac_input_end]);
    if !constant_time_eq(&expected_mac, &header.mac) {
        return Err(Refusal::new(RefusalCode::HeaderMacMismatch, "file header"));
    }
    Ok(())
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
    open_multi(object, &[keypair])
}

/// Open a `signetfile/1` object with several keypairs — the grouped
/// form of [`open`], where the keypairs together must satisfy the
/// file's group threshold. For an ungrouped file any one keypair
/// that opens a stanza suffices.
///
/// # Errors
/// The [`open`] refusals, plus `group_threshold_unmet` if the
/// presented keypairs satisfy fewer groups than the file requires.
pub fn open_multi(object: &[u8], keypairs: &[&RecipientKeypair]) -> Result<Vec<u8>> {
    let header = parse_header(object)?;
    let file_key = unwrap_file_key(&header, keypairs)?;
    verify_header_mac(object, &header, &file_key)?;
    decrypt_payload(
        &object[header.payload_start..],
        &file_key,
        &header.stream_nonce,
    )
}

/// Re-wrap an ungrouped file to a new recipient set (§4.3.4): the
/// file key and the payload bytes are preserved exactly; only the
/// stanza region and the header MAC change. This is the routine
/// rotation act — retire a leaked or departed recipient in one step.
///
/// # Errors
/// The [`open`] refusals for the presented object and keypairs;
/// `field_malformed` for an empty or oversized new recipient set.
pub fn rewrap(
    object: &[u8],
    keypairs: &[&RecipientKeypair],
    new_recipients: &[RecipientPublic],
) -> Result<Vec<u8>> {
    if new_recipients.is_empty() || new_recipients.len() > RECIPIENTS_MAX {
        return Err(Refusal::new(RefusalCode::FieldMalformed, "recipient set"));
    }
    let header = parse_header(object)?;
    if matches!(header.region, RecipientRegion::Groups(_)) {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "grouped file: use rewrap_grouped",
        ));
    }
    let file_key = unwrap_file_key(&header, keypairs)?;
    verify_header_mac(object, &header, &file_key)?;
    let mut stanzas = Vec::with_capacity(new_recipients.len());
    for recipient in new_recipients {
        stanzas.push(signet_kem::wrap(&file_key, recipient)?);
    }
    let mut out = Vec::with_capacity(object.len());
    out.extend_from_slice(MAGIC_FILE);
    signet_format::write_field(&mut out, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(&mut out, tag::STANZAS, &pack_stanzas(&stanzas)?)?;
    signet_format::write_field(&mut out, tag::STREAM_NONCE, &header.stream_nonce)?;
    let mac = header_mac(&file_key, &out);
    signet_format::write_field(&mut out, tag::HEADER_MAC, &mac)?;
    out.extend_from_slice(&object[header.payload_start..]);
    Ok(out)
}

/// Re-wrap a grouped file (§4.3.4 for key groups): every group's
/// share is re-wrapped to the group's new recipients; the dealing,
/// the group threshold, the share coordinates, the file key, and the
/// payload bytes are all preserved exactly.
///
/// Rewrap is a full-custody act: it needs one authorised keypair per
/// group (every share must be re-issued), unlike opening, which
/// needs only the group threshold.
///
/// # Errors
/// The [`open`] refusals; `group_threshold_unmet` if the presented
/// keypairs do not cover every group; `field_malformed` if
/// `new_groups` does not name the file's groups in order.
pub fn rewrap_grouped(
    object: &[u8],
    keypairs: &[&RecipientKeypair],
    new_groups: &[GroupSpec],
) -> Result<Vec<u8>> {
    let header = parse_header(object)?;
    let RecipientRegion::Groups(groups) = &header.region else {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "ungrouped file: use rewrap",
        ));
    };
    if new_groups.len() != groups.groups.len()
        || new_groups
            .iter()
            .zip(groups.groups.iter())
            .any(|(new, old)| new.name != old.name)
    {
        return Err(Refusal::new(
            RefusalCode::FieldMalformed,
            "rewrap group set must name the file's groups in order",
        ));
    }
    for group in new_groups {
        if group.recipients.is_empty() || group.recipients.len() > RECIPIENTS_MAX {
            return Err(Refusal::new(
                RefusalCode::FieldMalformed,
                "group recipient set",
            ));
        }
    }
    // Collect every group's share (full custody), recover the file
    // key, and verify the MAC before re-issuing anything (C5).
    let mut shares: Vec<Vec<u8>> = Vec::with_capacity(groups.groups.len());
    for group in &groups.groups {
        let mut found = None;
        'group: for stanza in &group.stanzas {
            for keypair in keypairs {
                if let Ok(share_y) = signet_kem::unwrap(stanza, keypair) {
                    let mut share = Vec::with_capacity(1 + FILE_KEY_BYTES);
                    share.push(group.share_x);
                    share.extend_from_slice(share_y.as_ref());
                    found = Some(share);
                    break 'group;
                }
            }
        }
        let share = found.ok_or_else(|| {
            Refusal::new(RefusalCode::GroupThresholdUnmet, "rewrap needs every group")
        })?;
        shares.push(share);
    }
    let refs: Vec<&[u8]> = shares.iter().map(Vec::as_slice).collect();
    let recovered = signet_threshold::recover(&refs, groups.group_threshold)?;
    let file_key: [u8; FILE_KEY_BYTES] = recovered
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "recovered key length"))?;
    let file_key = Zeroizing::new(file_key);
    verify_header_mac(object, &header, &file_key)?;

    let mut packed_groups = Vec::with_capacity(groups.groups.len());
    for ((old, new), share) in groups
        .groups
        .iter()
        .zip(new_groups.iter())
        .zip(shares.iter())
    {
        let share_y: &[u8; FILE_KEY_BYTES] = share[1..]
            .try_into()
            .map_err(|_| Refusal::new(RefusalCode::FieldMalformed, "group share length"))?;
        let mut stanzas = Vec::with_capacity(new.recipients.len());
        for recipient in &new.recipients {
            stanzas.push(signet_kem::wrap(share_y, recipient)?);
        }
        packed_groups.push((old.name.clone(), old.share_x, stanzas));
    }
    let mut out = Vec::with_capacity(object.len());
    out.extend_from_slice(MAGIC_FILE);
    signet_format::write_field(&mut out, tag::SUITE, &[Suite::W1.to_byte()])?;
    signet_format::write_field(
        &mut out,
        tag::GROUPS,
        &pack_groups(groups.group_threshold, &packed_groups)?,
    )?;
    signet_format::write_field(&mut out, tag::STREAM_NONCE, &header.stream_nonce)?;
    let mac = header_mac(&file_key, &out);
    signet_format::write_field(&mut out, tag::HEADER_MAC, &mac)?;
    out.extend_from_slice(&object[header.payload_start..]);
    Ok(out)
}

/// Full rotation of an ungrouped file (§4.3.4): open it, then seal
/// the plaintext afresh — a **new** file key and a re-encrypted
/// payload. Distinct from [`rewrap`]; this is the act for suspected
/// file-key compromise.
///
/// # Errors
/// The [`open`] and [`seal`] refusals.
pub fn rotate(
    object: &[u8],
    keypairs: &[&RecipientKeypair],
    new_recipients: &[RecipientPublic],
) -> Result<Vec<u8>> {
    let plaintext = open_multi(object, keypairs)?;
    seal(&plaintext, new_recipients)
}

/// Full rotation of a grouped file: a new file key, a fresh dealing
/// of that new key (rotation is C2's named exception — the *secret*
/// is new), and a re-encrypted payload.
///
/// # Errors
/// The [`open`] and [`seal_grouped`] refusals.
pub fn rotate_grouped(
    object: &[u8],
    keypairs: &[&RecipientKeypair],
    new_groups: &[GroupSpec],
    group_threshold: u8,
) -> Result<Vec<u8>> {
    let plaintext = open_multi(object, keypairs)?;
    seal_grouped(&plaintext, new_groups, group_threshold)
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

    // ---- Tranche 2: key groups, rotation, structured hand-off ----

    fn group(name: &str, keypairs: &[&RecipientKeypair]) -> GroupSpec {
        GroupSpec {
            name: name.to_string(),
            recipients: keypairs.iter().map(|kp| kp.public().clone()).collect(),
        }
    }

    #[test]
    fn grouped_two_of_two_drill() {
        // The determination's Phase-2 threshold drill, landed early:
        // a 2-of-2 group file refuses with one group absent and opens
        // with both.
        let owner = RecipientKeypair::generate();
        let recovery = RecipientKeypair::generate();
        let groups = [group("owner", &[&owner]), group("recovery", &[&recovery])];
        let sealed = seal_grouped(b"ca backup", &groups, 2).expect("seal grouped");
        let err = open_multi(&sealed, &[&owner]).expect_err("one group absent refused");
        assert_eq!(err.code, RefusalCode::GroupThresholdUnmet);
        let opened = open_multi(&sealed, &[&owner, &recovery]).expect("both groups open");
        assert_eq!(opened, b"ca backup");
    }

    #[test]
    fn grouped_two_of_three_any_two() {
        let a = RecipientKeypair::generate();
        let b = RecipientKeypair::generate();
        let c = RecipientKeypair::generate();
        let groups = [group("a", &[&a]), group("b", &[&b]), group("c", &[&c])];
        let sealed = seal_grouped(b"shared secret", &groups, 2).expect("seal grouped");
        for pair in [[&a, &b], [&a, &c], [&b, &c]] {
            let opened = open_multi(&sealed, &pair).expect("any two groups open");
            assert_eq!(opened, b"shared secret");
        }
        let err = open_multi(&sealed, &[&a]).expect_err("one of three refused");
        assert_eq!(err.code, RefusalCode::GroupThresholdUnmet);
    }

    #[test]
    fn grouped_threshold_one_is_refused() {
        // Audit C3 at the file layer: a 1-of-n "threshold" is no
        // threshold at all.
        let a = RecipientKeypair::generate();
        let groups = [group("a", &[&a]), group("b", &[&a])];
        let err = seal_grouped(b"x", &groups, 1).expect_err("threshold 1 refused");
        assert_eq!(err.code, RefusalCode::ThresholdInvalid);
        let err = seal_grouped(b"x", &groups, 3).expect_err("threshold over groups refused");
        assert_eq!(err.code, RefusalCode::ThresholdInvalid);
    }

    #[test]
    fn grouped_mixed_dealing_fails_the_mac() {
        // Audit F5, compensated by C5: splice file B's group-0 stanza
        // into file A (same recipients, so the stanza unwraps). The
        // recovered "key" is a mix of two dealings; it is trusted
        // only after the header MAC — which refuses it.
        let owner = RecipientKeypair::generate();
        let recovery = RecipientKeypair::generate();
        let groups = [group("owner", &[&owner]), group("recovery", &[&recovery])];
        let sealed_a = seal_grouped(b"file a", &groups, 2).expect("seal a");
        let sealed_b = seal_grouped(b"file b", &groups, 2).expect("seal b");
        let header_a = parse_header(&sealed_a).expect("parse a");
        let header_b = parse_header(&sealed_b).expect("parse b");
        let (RecipientRegion::Groups(groups_a), RecipientRegion::Groups(groups_b)) =
            (&header_a.region, &header_b.region)
        else {
            panic!("grouped headers");
        };
        // Rebuild A's groups region with B's group-0 stanzas.
        let mut region_groups = Vec::new();
        for (index, group_a) in groups_a.groups.iter().enumerate() {
            let source = if index == 0 {
                &groups_b.groups[0]
            } else {
                group_a
            };
            let stanzas = source
                .stanzas
                .iter()
                .map(|stanza| stanza.to_vec())
                .collect();
            region_groups.push((group_a.name.clone(), group_a.share_x, stanzas));
        }
        let mut spliced = Vec::new();
        spliced.extend_from_slice(MAGIC_FILE);
        signet_format::write_field(&mut spliced, tag::SUITE, &[Suite::W1.to_byte()])
            .expect("suite");
        signet_format::write_field(
            &mut spliced,
            tag::GROUPS,
            &pack_groups(groups_a.group_threshold, &region_groups).expect("pack"),
        )
        .expect("groups");
        signet_format::write_field(&mut spliced, tag::STREAM_NONCE, &header_a.stream_nonce)
            .expect("nonce");
        // Keep A's original MAC field bytes: the splice is exactly
        // the tampering the MAC exists to catch, at the C5 step.
        let mac_field_len = 5 + 32;
        spliced.extend_from_slice(
            &sealed_a[header_a.mac_input_end..header_a.mac_input_end + mac_field_len],
        );
        spliced.extend_from_slice(&sealed_a[header_a.payload_start..]);
        let err =
            open_multi(&spliced, &[&owner, &recovery]).expect_err("mixed dealing must not open");
        assert_eq!(err.code, RefusalCode::HeaderMacMismatch);
    }

    #[test]
    fn grouped_bit_flipped_stanza_fails_unwrap() {
        // Audit F5 at the stanza layer: a bit-flipped share never
        // reaches recovery — its AEAD unwrap fails first (C5).
        let owner = RecipientKeypair::generate();
        let recovery = RecipientKeypair::generate();
        let groups = [group("owner", &[&owner]), group("recovery", &[&recovery])];
        let sealed = seal_grouped(b"flip check", &groups, 2).expect("seal grouped");
        let header = parse_header(&sealed).expect("parse");
        let RecipientRegion::Groups(parsed) = &header.region else {
            panic!("grouped header");
        };
        // Flip the last byte of group 0's only stanza in place: find
        // its offset by re-packing the region up to it is overkill —
        // the stanza sits inside the GROUPS field; flipping any byte
        // in the second half of the header region lands in stanza or
        // MAC territory, both of which must refuse. Flip precisely:
        // the last byte before the stream-nonce field is inside the
        // groups field's final stanza.
        let mut tampered = sealed.clone();
        let nonce_field_start = {
            // stream nonce field begins 16 bytes of value + 5 framing
            // before the MAC input end.
            header.mac_input_end - (5 + 16)
        };
        tampered[nonce_field_start - 1] ^= 0x01;
        let err =
            open_multi(&tampered, &[&owner, &recovery]).expect_err("bit-flipped stanza refused");
        assert!(matches!(
            err.code,
            RefusalCode::GroupThresholdUnmet | RefusalCode::HeaderMacMismatch
        ));
        let _ = parsed;
    }

    #[test]
    fn rewrap_preserves_payload_and_retires_recipient() {
        let alice = RecipientKeypair::generate();
        let bob = RecipientKeypair::generate();
        let plaintext = plaintext_pattern(CHUNK_BYTES + 500);
        let sealed = seal(&plaintext, &[alice.public().clone()]).expect("seal");
        let rewrapped = rewrap(&sealed, &[&alice], &[bob.public().clone()]).expect("rewrap");
        let old_header = parse_header(&sealed).expect("parse old");
        let new_header = parse_header(&rewrapped).expect("parse new");
        assert_eq!(
            &sealed[old_header.payload_start..],
            &rewrapped[new_header.payload_start..],
            "rewrap must not touch payload bytes"
        );
        let err = open(&rewrapped, &alice).expect_err("retired recipient refused");
        assert_eq!(err.code, RefusalCode::StanzaNotFound);
        assert_eq!(
            open(&rewrapped, &bob).expect("new recipient opens"),
            plaintext
        );
    }

    #[test]
    fn rewrap_grouped_preserves_payload_and_dealing() {
        let owner = RecipientKeypair::generate();
        let recovery_old = RecipientKeypair::generate();
        let recovery_new = RecipientKeypair::generate();
        let groups = [
            group("owner", &[&owner]),
            group("recovery", &[&recovery_old]),
        ];
        let plaintext = plaintext_pattern(1000);
        let sealed = seal_grouped(&plaintext, &groups, 2).expect("seal grouped");
        let new_groups = [
            group("owner", &[&owner]),
            group("recovery", &[&recovery_new]),
        ];
        let rewrapped =
            rewrap_grouped(&sealed, &[&owner, &recovery_old], &new_groups).expect("rewrap");
        let old_header = parse_header(&sealed).expect("parse old");
        let new_header = parse_header(&rewrapped).expect("parse new");
        assert_eq!(
            &sealed[old_header.payload_start..],
            &rewrapped[new_header.payload_start..],
            "grouped rewrap must not touch payload bytes"
        );
        // The dealing is unchanged: the same share coordinates serve.
        let (RecipientRegion::Groups(old_g), RecipientRegion::Groups(new_g)) =
            (&old_header.region, &new_header.region)
        else {
            panic!("grouped headers");
        };
        for (old_group, new_group) in old_g.groups.iter().zip(new_g.groups.iter()) {
            assert_eq!(old_group.share_x, new_group.share_x);
        }
        let err = open_multi(&rewrapped, &[&owner, &recovery_old])
            .expect_err("retired group member refused");
        assert_eq!(err.code, RefusalCode::GroupThresholdUnmet);
        let opened = open_multi(&rewrapped, &[&owner, &recovery_new]).expect("new member opens");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn rewrap_grouped_needs_every_group() {
        let owner = RecipientKeypair::generate();
        let recovery = RecipientKeypair::generate();
        let groups = [group("owner", &[&owner]), group("recovery", &[&recovery])];
        let sealed = seal_grouped(b"custody", &groups, 2).expect("seal grouped");
        // Owner alone can *open* nothing here (2-of-2), and rewrap
        // needs full custody regardless of threshold.
        let err = rewrap_grouped(&sealed, &[&owner], &groups)
            .expect_err("rewrap without every group refused");
        assert_eq!(err.code, RefusalCode::GroupThresholdUnmet);
    }

    #[test]
    fn rotate_changes_the_payload_and_the_key() {
        let alice = RecipientKeypair::generate();
        let bob = RecipientKeypair::generate();
        let sealed = seal(b"rotate me", &[alice.public().clone()]).expect("seal");
        let rotated = rotate(&sealed, &[&alice], &[bob.public().clone()]).expect("rotate");
        let old_header = parse_header(&sealed).expect("parse old");
        let new_header = parse_header(&rotated).expect("parse new");
        assert_ne!(
            &sealed[old_header.payload_start..],
            &rotated[new_header.payload_start..],
            "full rotation re-encrypts the payload"
        );
        assert_eq!(open(&rotated, &bob).expect("rotated opens"), b"rotate me");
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
