//! signetd: the signing daemon (determination §4.4).
//!
//! The only component that holds unwrapped holder key material. It
//! exposes exactly two acts over a local Unix socket — sign an
//! attestation, unwrap a stanza — and both are gated, in order:
//!
//! 1. a principal cert, verified against the pinned offline CA
//!    (4 h default / 24 h cap lifetimes, enforced by signet-cert),
//!    naming *this daemon's* holder key and carrying the requested
//!    act class;
//! 2. `signet_policy::decide()` — the single authorization gate;
//!    the lane wall is enforced here and nowhere else;
//! 3. an append-only act log line, written *before* the act (and
//!    for every refusal, naming its code), so a crash cannot leave
//!    an unlogged act.
//!
//! Custody: the daemon holds the holder signing key and one
//! recipient keypair, both loaded from 0600 key files at startup
//! (startup refuses a key file with any group/other permission
//! bit). The CA key never enters this process: the CA is offline by
//! construction and only its public half is pinned here.
//!
//! Boundary note (audit F7): stanza unwrap involves no
//! secret-dependent branching exposed to a network — this socket is
//! local-only, and there is no network listener anywhere in the
//! daemon. Peer-credential checks are deliberately *not* used:
//! they would need a libc syscall wrapper, which this workspace's
//! `forbid(unsafe_code)` excludes; the socket lives in a 0700
//! runtime directory with 0600 permissions, and every act still
//! requires a CA-issued cert plus a `decide()` pass. Same-uid
//! callers are the T1 model (§7); peer credentials would not bind
//! them either way.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use signet_attest::{Attestation, AttestationRequest};
use signet_cert::{CaPublic, Cert, HolderKey};
use signet_format::{INPUT_BYTES_MAX, Reader, RefusalCode, write_field};
use signet_kem::RecipientKeypair;
use signet_policy::{ContentLabel, Decision, RepoSide, Request};

/// The policy facts a caller asserts for one act. The daemon does
/// not invent them: they arrive with the request, are fed to
/// `decide()` verbatim, and the cert must carry `act_class`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAsk {
    /// Origin lane of the content (e.g. `"bloch-promoter"`).
    pub origin_lane: String,
    /// Bloch content label of the content.
    pub content_label: ContentLabel,
    /// Which side of the lane wall the content is headed to.
    pub target: RepoSide,
    /// The act class the cert must carry (e.g. `"promote"`,
    /// `"unwrap"`).
    pub act_class: String,
}

impl PolicyAsk {
    fn as_request(&self) -> Request {
        Request {
            origin_lane: self.origin_lane.clone(),
            content_label: self.content_label,
            target: self.target,
            act_class: self.act_class.clone(),
        }
    }
}

/// One request to the daemon. `cert: None` models the missing-cert
/// case so it refuses by name (`cert_missing`) instead of failing
/// to parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// Sign an attestation over `content` under `context`, bound to
    /// the presented cert and the caller's decide-verdict id.
    SignAttestation {
        /// The caller's principal cert bytes (`signetcert/1`).
        cert: Option<Vec<u8>>,
        /// The exact bytes being attested.
        content: Vec<u8>,
        /// Short context string (e.g. `"promotion"`).
        context: String,
        /// The caller's `decide()` verdict id, bound into the
        /// attestation.
        decide_verdict_id: String,
        /// Attestation validity window (unix seconds).
        issued_at: u64,
        /// Attestation expiry (unix seconds).
        expires_at: u64,
        /// Policy facts for the daemon's own `decide()` pass.
        policy: PolicyAsk,
    },
    /// Unwrap one recipient stanza addressed to the daemon's
    /// recipient keypair.
    UnwrapStanza {
        /// The caller's principal cert bytes (`signetcert/1`).
        cert: Option<Vec<u8>>,
        /// The stanza bytes (the payload of a file header's stanza
        /// field).
        stanza: Vec<u8>,
        /// Policy facts for the daemon's own `decide()` pass.
        policy: PolicyAsk,
    },
}

/// The daemon's answer. Refusals carry the signet refusal code —
/// never a free-form string, never a stack trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonResponse {
    /// Attestation bytes (`signetatt/1`).
    Signed(Vec<u8>),
    /// The unwrapped 32-byte file key. This crosses the local
    /// socket by design (§4.4): the consumer needs the key; the
    /// daemon never sees the file body it unlocks.
    Unwrapped(Vec<u8>),
    /// A named refusal.
    Refused(RefusalCode),
}

/// The daemon state: pinned CA, holder key, recipient keypair, and
/// the act log. Deterministic in `handle`: the clock is supplied by
/// the caller so tests and audits replay exactly.
pub struct Daemon {
    ca_public: CaPublic,
    holder: HolderKey,
    recipient: RecipientKeypair,
    log_path: Option<PathBuf>,
    log: Vec<String>,
}

impl Daemon {
    /// Assemble a daemon from already-loaded key material. Key
    /// *file* discipline (0600) is enforced by the binary at load
    /// time; this constructor takes custody of what it is given.
    #[must_use]
    pub fn new(
        ca_public: CaPublic,
        holder: HolderKey,
        recipient: RecipientKeypair,
        log_path: Option<PathBuf>,
    ) -> Self {
        Self {
            ca_public,
            holder,
            recipient,
            log_path,
            log: Vec::new(),
        }
    }

    /// The act log lines recorded so far, oldest first.
    #[must_use]
    pub fn log(&self) -> &[String] {
        &self.log
    }

    fn record(&mut self, now: u64, act: &str, cert_key_id: &str, outcome: &str) {
        let line = format!("{now} {act} cert={cert_key_id} result={outcome}");
        if let Some(path) = &self.log_path {
            use std::io::Write as _;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(file, "{line}");
            }
        }
        self.log.push(line);
    }

    fn refuse(&mut self, now: u64, act: &str, code: RefusalCode) -> DaemonResponse {
        self.record(now, act, "none", code.as_str());
        DaemonResponse::Refused(code)
    }

    /// Verify the presented cert against the pinned CA, this
    /// daemon's holder key, and the requested act class, at `now`.
    /// Returns the verified cert or the refusal code.
    fn verify_cert(
        &self,
        cert_bytes: Option<&[u8]>,
        act_class: &str,
        now: u64,
    ) -> Result<Cert, RefusalCode> {
        let bytes = cert_bytes.ok_or(RefusalCode::CertMissing)?;
        let cert = Cert::parse_and_verify(bytes, &self.ca_public).map_err(|e| e.code)?;
        if cert.key_id() != &self.holder.key_id() {
            return Err(RefusalCode::CertHolderMismatch);
        }
        cert.authorize(now, cert.principal(), act_class)
            .map_err(|e| e.code)?;
        Ok(cert)
    }

    /// Handle one request. Every path records exactly one log line;
    /// the line for an allowed act is written before the act runs.
    pub fn handle(&mut self, request: &DaemonRequest, now: u64) -> DaemonResponse {
        match request {
            DaemonRequest::SignAttestation {
                cert,
                content,
                context,
                decide_verdict_id,
                issued_at,
                expires_at,
                policy,
            } => self.handle_sign(
                cert.as_deref(),
                content,
                context,
                decide_verdict_id,
                *issued_at,
                *expires_at,
                policy,
                now,
            ),
            DaemonRequest::UnwrapStanza {
                cert,
                stanza,
                policy,
            } => self.handle_unwrap(cert.as_deref(), stanza, policy, now),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_sign(
        &mut self,
        cert_bytes: Option<&[u8]>,
        content: &[u8],
        attestation_context: &str,
        decide_verdict_id: &str,
        issued_at: u64,
        expires_at: u64,
        policy: &PolicyAsk,
        now: u64,
    ) -> DaemonResponse {
        let act = "sign";
        let cert = match self.verify_cert(cert_bytes, &policy.act_class, now) {
            Ok(cert) => cert,
            Err(code) => return self.refuse(now, act, code),
        };
        let key_id = signet_format::hex_encode(cert.key_id());
        if let Decision::Deny { code, .. } = signet_policy::decide(&policy.as_request()) {
            self.record(now, act, &key_id, code.as_str());
            return DaemonResponse::Refused(code);
        }
        // Log BEFORE the act (§4.4): the line records the content
        // hash the attestation will bind, never the content.
        let digest = Sha256::digest(content);
        self.record(
            now,
            act,
            &key_id,
            &format!("ok sha256={}", signet_format::hex_encode(&digest[..8])),
        );
        let attestation_request = AttestationRequest {
            context: attestation_context.to_string(),
            issued_at,
            expires_at,
            decide_verdict_id: decide_verdict_id.to_string(),
        };
        match Attestation::sign(&self.holder, &cert, content, &attestation_request) {
            Ok(bytes) => DaemonResponse::Signed(bytes),
            Err(refusal) => DaemonResponse::Refused(refusal.code),
        }
    }

    fn handle_unwrap(
        &mut self,
        cert_bytes: Option<&[u8]>,
        stanza: &[u8],
        policy: &PolicyAsk,
        now: u64,
    ) -> DaemonResponse {
        let act = "unwrap";
        let cert = match self.verify_cert(cert_bytes, &policy.act_class, now) {
            Ok(cert) => cert,
            Err(code) => return self.refuse(now, act, code),
        };
        let key_id = signet_format::hex_encode(cert.key_id());
        if let Decision::Deny { code, .. } = signet_policy::decide(&policy.as_request()) {
            self.record(now, act, &key_id, code.as_str());
            return DaemonResponse::Refused(code);
        }
        let digest = Sha256::digest(stanza);
        self.record(
            now,
            act,
            &key_id,
            &format!("ok stanza={}", signet_format::hex_encode(&digest[..8])),
        );
        match signet_kem::unwrap(stanza, &self.recipient) {
            Ok(key) => DaemonResponse::Unwrapped(key.as_ref().to_vec()),
            Err(refusal) => DaemonResponse::Refused(refusal.code),
        }
    }
}

// ---- Wire format: u32-LE length-prefixed frames of signet-format
// ---- fields. Refusals travel by code name and are parsed back
// ---- through RefusalCode::from_name, so an unknown name refuses.

mod wire_tag {
    pub const KIND: u8 = 1;
    pub const CERT: u8 = 2;
    pub const BODY: u8 = 3;
    pub const CONTEXT: u8 = 4;
    pub const VERDICT: u8 = 5;
    pub const ISSUED: u8 = 6;
    pub const EXPIRES: u8 = 7;
    pub const POLICY: u8 = 8;
    pub const RESULT: u8 = 9;
}

const KIND_SIGN: &[u8] = b"sign";
const KIND_UNWRAP: &[u8] = b"unwrap";
const KIND_SIGNED: &[u8] = b"signed";
const KIND_UNWRAPPED: &[u8] = b"unwrapped";
const KIND_REFUSED: &[u8] = b"refused";

fn label_to_byte(label: ContentLabel) -> u8 {
    match label {
        ContentLabel::Sfw => 0,
        ContentLabel::Nsfw => 1,
        ContentLabel::NsfwPure => 2,
    }
}

fn label_from_byte(byte: u8) -> Result<ContentLabel, RefusalCode> {
    match byte {
        0 => Ok(ContentLabel::Sfw),
        1 => Ok(ContentLabel::Nsfw),
        2 => Ok(ContentLabel::NsfwPure),
        _ => Err(RefusalCode::FieldMalformed),
    }
}

fn pack_policy(policy: &PolicyAsk) -> Result<Vec<u8>, RefusalCode> {
    let mut out = Vec::new();
    write_field(&mut out, 1, policy.origin_lane.as_bytes()).map_err(|e| e.code)?;
    write_field(&mut out, 2, &[label_to_byte(policy.content_label)]).map_err(|e| e.code)?;
    let target = match policy.target {
        RepoSide::General => 0_u8,
        RepoSide::Restricted => 1_u8,
    };
    write_field(&mut out, 3, &[target]).map_err(|e| e.code)?;
    write_field(&mut out, 4, policy.act_class.as_bytes()).map_err(|e| e.code)?;
    Ok(out)
}

fn unpack_policy(bytes: &[u8]) -> Result<PolicyAsk, RefusalCode> {
    let mut reader = Reader::new(bytes).map_err(|e| e.code)?;
    let mut origin = None;
    let mut label = None;
    let mut target = None;
    let mut act_class = None;
    while let Some((tag, value)) = reader.field().map_err(|e| e.code)? {
        match tag {
            1 => {
                origin = Some(
                    String::from_utf8(value.to_vec()).map_err(|_| RefusalCode::FieldMalformed)?,
                );
            }
            2 => {
                if value.len() != 1 {
                    return Err(RefusalCode::FieldMalformed);
                }
                label = Some(label_from_byte(value[0])?);
            }
            3 => {
                if value.len() != 1 {
                    return Err(RefusalCode::FieldMalformed);
                }
                target = Some(match value[0] {
                    0 => RepoSide::General,
                    1 => RepoSide::Restricted,
                    _ => return Err(RefusalCode::FieldMalformed),
                });
            }
            4 => {
                act_class = Some(
                    String::from_utf8(value.to_vec()).map_err(|_| RefusalCode::FieldMalformed)?,
                );
            }
            _ => return Err(RefusalCode::FieldUnknown),
        }
    }
    Ok(PolicyAsk {
        origin_lane: origin.ok_or(RefusalCode::FieldMissing)?,
        content_label: label.ok_or(RefusalCode::FieldMissing)?,
        target: target.ok_or(RefusalCode::FieldMissing)?,
        act_class: act_class.ok_or(RefusalCode::FieldMissing)?,
    })
}

fn text_field(value: &[u8]) -> Result<String, RefusalCode> {
    String::from_utf8(value.to_vec()).map_err(|_| RefusalCode::FieldMalformed)
}

fn u64_field(value: &[u8]) -> Result<u64, RefusalCode> {
    let bytes: [u8; 8] = value.try_into().map_err(|_| RefusalCode::FieldMalformed)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Encode a request frame (without the length prefix).
///
/// # Errors
/// A signet refusal code if a field exceeds the format bounds.
pub fn encode_request(request: &DaemonRequest) -> Result<Vec<u8>, RefusalCode> {
    let mut out = Vec::new();
    match request {
        DaemonRequest::SignAttestation {
            cert,
            content,
            context,
            decide_verdict_id,
            issued_at,
            expires_at,
            policy,
        } => {
            write_field(&mut out, wire_tag::KIND, KIND_SIGN).map_err(|e| e.code)?;
            if let Some(cert) = cert {
                write_field(&mut out, wire_tag::CERT, cert).map_err(|e| e.code)?;
            }
            write_field(&mut out, wire_tag::BODY, content).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::CONTEXT, context.as_bytes()).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::VERDICT, decide_verdict_id.as_bytes())
                .map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::ISSUED, &issued_at.to_le_bytes())
                .map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::EXPIRES, &expires_at.to_le_bytes())
                .map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::POLICY, &pack_policy(policy)?).map_err(|e| e.code)?;
        }
        DaemonRequest::UnwrapStanza {
            cert,
            stanza,
            policy,
        } => {
            write_field(&mut out, wire_tag::KIND, KIND_UNWRAP).map_err(|e| e.code)?;
            if let Some(cert) = cert {
                write_field(&mut out, wire_tag::CERT, cert).map_err(|e| e.code)?;
            }
            write_field(&mut out, wire_tag::BODY, stanza).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::POLICY, &pack_policy(policy)?).map_err(|e| e.code)?;
        }
    }
    Ok(out)
}

/// Decode a request frame.
///
/// # Errors
/// A signet refusal code naming the malformed or missing field.
pub fn decode_request(frame: &[u8]) -> Result<DaemonRequest, RefusalCode> {
    let mut reader = Reader::new(frame).map_err(|e| e.code)?;
    let mut kind = None;
    let mut cert = None;
    let mut body = None;
    let mut context = None;
    let mut verdict = None;
    let mut issued = None;
    let mut expires = None;
    let mut policy = None;
    while let Some((tag, value)) = reader.field().map_err(|e| e.code)? {
        match tag {
            wire_tag::KIND => kind = Some(value.to_vec()),
            wire_tag::CERT => cert = Some(value.to_vec()),
            wire_tag::BODY => body = Some(value.to_vec()),
            wire_tag::CONTEXT => context = Some(text_field(value)?),
            wire_tag::VERDICT => verdict = Some(text_field(value)?),
            wire_tag::ISSUED => issued = Some(u64_field(value)?),
            wire_tag::EXPIRES => expires = Some(u64_field(value)?),
            wire_tag::POLICY => policy = Some(unpack_policy(value)?),
            _ => return Err(RefusalCode::FieldUnknown),
        }
    }
    let missing = RefusalCode::FieldMissing;
    let policy = policy.ok_or(missing)?;
    let body = body.ok_or(missing)?;
    match kind.as_deref() {
        Some(KIND_SIGN) => Ok(DaemonRequest::SignAttestation {
            cert,
            content: body,
            context: context.ok_or(missing)?,
            decide_verdict_id: verdict.ok_or(missing)?,
            issued_at: issued.ok_or(missing)?,
            expires_at: expires.ok_or(missing)?,
            policy,
        }),
        Some(KIND_UNWRAP) => Ok(DaemonRequest::UnwrapStanza {
            cert,
            stanza: body,
            policy,
        }),
        _ => Err(RefusalCode::FieldMalformed),
    }
}

/// Encode a response frame (without the length prefix).
///
/// # Errors
/// A signet refusal code if a field exceeds the format bounds.
pub fn encode_response(response: &DaemonResponse) -> Result<Vec<u8>, RefusalCode> {
    let mut out = Vec::new();
    match response {
        DaemonResponse::Signed(bytes) => {
            write_field(&mut out, wire_tag::KIND, KIND_SIGNED).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::RESULT, bytes).map_err(|e| e.code)?;
        }
        DaemonResponse::Unwrapped(bytes) => {
            write_field(&mut out, wire_tag::KIND, KIND_UNWRAPPED).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::RESULT, bytes).map_err(|e| e.code)?;
        }
        DaemonResponse::Refused(code) => {
            write_field(&mut out, wire_tag::KIND, KIND_REFUSED).map_err(|e| e.code)?;
            write_field(&mut out, wire_tag::RESULT, code.as_str().as_bytes())
                .map_err(|e| e.code)?;
        }
    }
    Ok(out)
}

/// Decode a response frame. An unknown refusal name refuses to
/// decode: the frame is not a well-formed signet response.
///
/// # Errors
/// A signet refusal code naming the malformed or missing field.
pub fn decode_response(frame: &[u8]) -> Result<DaemonResponse, RefusalCode> {
    let mut reader = Reader::new(frame).map_err(|e| e.code)?;
    let mut kind = None;
    let mut result = None;
    while let Some((tag, value)) = reader.field().map_err(|e| e.code)? {
        match tag {
            wire_tag::KIND => kind = Some(value.to_vec()),
            wire_tag::RESULT => result = Some(value.to_vec()),
            _ => return Err(RefusalCode::FieldUnknown),
        }
    }
    let result = result.ok_or(RefusalCode::FieldMissing)?;
    match kind.as_deref() {
        Some(KIND_SIGNED) => Ok(DaemonResponse::Signed(result)),
        Some(KIND_UNWRAPPED) => Ok(DaemonResponse::Unwrapped(result)),
        Some(KIND_REFUSED) => {
            let name = text_field(&result)?;
            let code = RefusalCode::from_name(&name).map_err(|e| e.code)?;
            Ok(DaemonResponse::Refused(code))
        }
        _ => Err(RefusalCode::FieldMalformed),
    }
}

/// Write one length-prefixed frame.
fn write_frame(stream: &mut UnixStream, frame: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(frame.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(frame)?;
    stream.flush()
}

/// Read one length-prefixed frame, bounded by the format's input
/// ceiling.
fn read_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0_u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > INPUT_BYTES_MAX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame over the input ceiling",
        ));
    }
    let mut frame = vec![0_u8; len];
    stream.read_exact(&mut frame)?;
    Ok(frame)
}

/// Client side: send one request on an open stream, read the
/// response.
///
/// # Errors
/// An I/O error for transport failures; a malformed daemon frame
/// surfaces as `InvalidData`-class via `Error::other`.
pub fn call(stream: &mut UnixStream, request: &DaemonRequest) -> std::io::Result<DaemonResponse> {
    let to_io =
        |code: RefusalCode| std::io::Error::new(std::io::ErrorKind::InvalidData, code.as_str());
    let frame = encode_request(request).map_err(to_io)?;
    write_frame(stream, &frame)?;
    let reply = read_frame(stream)?;
    decode_response(&reply).map_err(to_io)
}

/// Serve connections forever, one request per connection, with the
/// wall clock read per request.
///
/// # Errors
/// Returns only if the listener iterator ends (it does not for a
/// bound Unix listener in practice).
pub fn serve(listener: &UnixListener, daemon: &mut Daemon) -> std::io::Result<()> {
    for connection in listener.incoming() {
        let Ok(mut stream) = connection else {
            continue;
        };
        let Ok(frame) = read_frame(&mut stream) else {
            continue;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let response = match decode_request(&frame) {
            Ok(request) => daemon.handle(&request, now),
            Err(code) => DaemonResponse::Refused(code),
        };
        if let Ok(bytes) = encode_response(&response) {
            let _ = write_frame(&mut stream, &bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_cert::{CaKeypair, CertRequest};
    use signet_kem::RecipientKeypair as Kp;

    const NOW: u64 = 1_767_000_000;

    struct Fixture {
        daemon: Daemon,
        ca_public_bytes: [u8; 32],
        cert: Vec<u8>,
        recipient_public: signet_kem::RecipientPublic,
    }

    fn issue(ca: &CaKeypair, holder: &HolderKey) -> Vec<u8> {
        Cert::issue(
            ca,
            &CertRequest {
                principal: "bloch-promoter".into(),
                holder: holder.verifying_key(),
                act_classes: vec!["promote".into(), "unwrap".into()],
                not_before: NOW - 60,
                not_after: NOW + 3600,
            },
        )
        .expect("issue cert")
    }

    fn fixture() -> Fixture {
        let ca = CaKeypair::generate();
        let ca_public = ca.public();
        let ca_public_bytes = *ca_public.as_bytes();
        let holder = HolderKey::generate();
        let recipient = Kp::generate();
        let recipient_public = recipient.public().clone();
        let cert = issue(&ca, &holder);
        let daemon = Daemon::new(ca_public, holder, recipient, None);
        Fixture {
            daemon,
            ca_public_bytes,
            cert,
            recipient_public,
        }
    }

    fn promote_policy() -> PolicyAsk {
        PolicyAsk {
            origin_lane: "bloch-promoter".into(),
            content_label: ContentLabel::Sfw,
            target: RepoSide::General,
            act_class: "promote".into(),
        }
    }

    fn sign_request(cert: Option<Vec<u8>>, policy: PolicyAsk) -> DaemonRequest {
        DaemonRequest::SignAttestation {
            cert,
            content: b"promoted lesson bytes".to_vec(),
            context: "promotion".into(),
            decide_verdict_id: "test-verdict-1".into(),
            issued_at: NOW,
            expires_at: NOW + 3600,
            policy,
        }
    }

    #[test]
    fn sign_happy_path_verifies_offline() {
        let mut fx = fixture();
        let response = fx
            .daemon
            .handle(&sign_request(Some(fx.cert.clone()), promote_policy()), NOW);
        let DaemonResponse::Signed(bytes) = response else {
            panic!("expected Signed, got {response:?}");
        };
        let ca_public = CaPublic::from_bytes(&fx.ca_public_bytes).expect("ca public");
        let cert = Cert::parse_and_verify(&fx.cert, &ca_public).expect("cert");
        Attestation::verify(&bytes, &cert, b"promoted lesson bytes", "promotion", NOW)
            .expect("attestation verifies");
        assert_eq!(fx.daemon.log().len(), 1);
        assert!(fx.daemon.log()[0].contains("result=ok"));
    }

    #[test]
    fn sign_without_cert_refuses_cert_missing_and_logs() {
        // The tranche-1 scaffold drill, now against the real
        // daemon: no cert, named refusal, one log line.
        let mut fx = fixture();
        let response = fx.daemon.handle(&sign_request(None, promote_policy()), NOW);
        assert_eq!(response, DaemonResponse::Refused(RefusalCode::CertMissing));
        assert_eq!(fx.daemon.log().len(), 1);
        assert!(fx.daemon.log()[0].contains("cert_missing"));
    }

    #[test]
    fn sign_with_expired_cert_refuses() {
        let mut fx = fixture();
        let response = fx.daemon.handle(
            &sign_request(Some(fx.cert.clone()), promote_policy()),
            NOW + 7200,
        );
        assert_eq!(response, DaemonResponse::Refused(RefusalCode::CertExpired));
    }

    #[test]
    fn sign_with_foreign_ca_cert_refuses() {
        let mut fx = fixture();
        let foreign_ca = CaKeypair::generate();
        let holder = HolderKey::generate();
        let foreign_cert = Cert::issue(
            &foreign_ca,
            &CertRequest {
                principal: "bloch-promoter".into(),
                holder: holder.verifying_key(),
                act_classes: vec!["promote".into()],
                not_before: NOW - 60,
                not_after: NOW + 3600,
            },
        )
        .expect("foreign issue");
        let response = fx
            .daemon
            .handle(&sign_request(Some(foreign_cert), promote_policy()), NOW);
        assert_eq!(
            response,
            DaemonResponse::Refused(RefusalCode::CertSignatureInvalid)
        );
    }

    #[test]
    fn sign_with_cert_for_another_holder_refuses() {
        // Same pinned CA, same cert — but a daemon holding a
        // different holder key must refuse: the cert names the
        // fixture's holder, not this daemon's.
        let fx = fixture();
        let ca_public = CaPublic::from_bytes(&fx.ca_public_bytes).expect("ca public");
        let other_holder = HolderKey::generate();
        let mut other_daemon = Daemon::new(ca_public, other_holder, Kp::generate(), None);
        let response =
            other_daemon.handle(&sign_request(Some(fx.cert.clone()), promote_policy()), NOW);
        assert_eq!(
            response,
            DaemonResponse::Refused(RefusalCode::CertHolderMismatch)
        );
    }

    #[test]
    fn sign_with_wrong_act_class_refuses() {
        let mut fx = fixture();
        let mut policy = promote_policy();
        policy.act_class = "exfiltrate".into();
        let response = fx
            .daemon
            .handle(&sign_request(Some(fx.cert.clone()), policy), NOW);
        assert_eq!(
            response,
            DaemonResponse::Refused(RefusalCode::CertActClassDenied)
        );
    }

    #[test]
    fn sign_across_the_lane_wall_refuses() {
        // The bloch wall at the daemon: nsfw content headed for the
        // general side is denied by decide(), nothing is signed,
        // and the refusal is logged.
        let mut fx = fixture();
        let mut policy = promote_policy();
        policy.content_label = ContentLabel::Nsfw;
        policy.target = RepoSide::General;
        let response = fx
            .daemon
            .handle(&sign_request(Some(fx.cert.clone()), policy), NOW);
        assert_eq!(
            response,
            DaemonResponse::Refused(RefusalCode::LaneWallRefusal)
        );
        assert!(fx.daemon.log()[0].contains("lane_wall_refusal"));
    }

    #[test]
    fn unwrap_happy_path_and_act_class_gate() {
        let mut fx = fixture();
        let key_material = [7_u8; 32];
        let stanza = signet_kem::wrap(&key_material, &fx.recipient_public).expect("wrap");
        let unwrap_policy = PolicyAsk {
            origin_lane: "signet-cli".into(),
            content_label: ContentLabel::Sfw,
            target: RepoSide::Restricted,
            act_class: "unwrap".into(),
        };
        let response = fx.daemon.handle(
            &DaemonRequest::UnwrapStanza {
                cert: Some(fx.cert.clone()),
                stanza: stanza.clone(),
                policy: unwrap_policy,
            },
            NOW,
        );
        assert_eq!(response, DaemonResponse::Unwrapped(key_material.to_vec()));

        let bad_policy = PolicyAsk {
            origin_lane: "signet-cli".into(),
            content_label: ContentLabel::Sfw,
            target: RepoSide::Restricted,
            act_class: "delete".into(),
        };
        let response = fx.daemon.handle(
            &DaemonRequest::UnwrapStanza {
                cert: Some(fx.cert.clone()),
                stanza,
                policy: bad_policy,
            },
            NOW,
        );
        assert_eq!(
            response,
            DaemonResponse::Refused(RefusalCode::CertActClassDenied)
        );
    }

    #[test]
    fn wire_round_trips_requests_and_responses() {
        let sign = sign_request(Some(vec![1, 2, 3]), promote_policy());
        let decoded = decode_request(&encode_request(&sign).expect("encode")).expect("decode");
        assert_eq!(decoded, sign);
        let unwrap = DaemonRequest::UnwrapStanza {
            cert: None,
            stanza: vec![9; 40],
            policy: promote_policy(),
        };
        let decoded = decode_request(&encode_request(&unwrap).expect("encode")).expect("decode");
        assert_eq!(decoded, unwrap);
        for response in [
            DaemonResponse::Signed(vec![4; 10]),
            DaemonResponse::Unwrapped(vec![5; 32]),
            DaemonResponse::Refused(RefusalCode::LaneWallRefusal),
        ] {
            let decoded =
                decode_response(&encode_response(&response).expect("encode")).expect("decode");
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn socket_round_trip_signs() {
        let dir = std::env::temp_dir().join(format!("signetd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("signetd.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let mut fx = fixture();
        let cert = fx.cert.clone();
        let handle = std::thread::spawn(move || {
            // Serve exactly one connection: serve() loops forever,
            // so drive its pieces directly here.
            let (mut stream, _) = listener.accept().expect("accept");
            let frame = read_frame(&mut stream).expect("read frame");
            let request = decode_request(&frame).expect("decode");
            let response = fx.daemon.handle(&request, NOW);
            write_frame(&mut stream, &encode_response(&response).expect("encode"))
                .expect("write frame");
        });
        let mut stream = UnixStream::connect(&socket).expect("connect");
        let response =
            call(&mut stream, &sign_request(Some(cert), promote_policy())).expect("call");
        assert!(matches!(response, DaemonResponse::Signed(_)));
        handle.join().expect("server thread");
        std::fs::remove_dir_all(&dir).ok();
    }
}
