//! signetd — the Signet signing daemon (SCAFFOLD, tranche 1).
//!
//! Design of record: DETERMINATION.md §4.3. signetd will be the only
//! component that ever holds an unwrapped holder key: a narrow,
//! audited local-socket API that signs pre-formed transcripts and
//! unwraps file keys for certs the daemon itself issued — structurally
//! unable to sign anything but the transcript formats in
//! `signet-format`, with every act logged. Key custody replaces the
//! ambient-authority pattern (cf. the estate's pinentry custody).
//!
//! THIS TRANCHE ships the request/response contract types and a
//! binary that refuses every request with `daemon_not_implemented`.
//! The socket server, holder-key custody, and transcript enforcement
//! are tranche 2 — the scaffold exists so consumers (bloch first) can
//! code against the contract now, and so the refusal is loud rather
//! than a silent fallback to ambient identity.

#![forbid(unsafe_code)]

use signet_format::RefusalCode;

/// One request over the daemon's local socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// Sign a pre-formed attestation transcript for the named cert.
    /// The daemon verifies the transcript's structure before signing;
    /// it never signs caller-composed bytes.
    SignAttestation {
        /// The `signetcert/1` bytes the request is made under.
        cert: Vec<u8>,
        /// The pre-formed transcript (everything but the signature).
        transcript: Vec<u8>,
    },
    /// Unwrap a recipient stanza for the named cert (file-key custody).
    UnwrapStanza {
        /// The `signetcert/1` bytes the request is made under.
        cert: Vec<u8>,
        /// The stanza bytes from a `signetfile/1` header.
        stanza: Vec<u8>,
    },
}

/// One response from the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonResponse {
    /// The requested signature bytes.
    Signed(Vec<u8>),
    /// The unwrapped file key.
    Unwrapped(Vec<u8>),
    /// Refused, by name, from the family refusal vocabulary.
    Refused(RefusalCode),
}

/// Answer a request. Tranche-1 scaffold: every request is refused
/// with `daemon_not_implemented`. Tranche 2 replaces this body with
/// the socket server's dispatch; the signature stays.
#[must_use]
pub fn answer(_request: &DaemonRequest) -> DaemonResponse {
    DaemonResponse::Refused(RefusalCode::DaemonNotImplemented)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_refuses_everything_by_name() {
        let sign = DaemonRequest::SignAttestation {
            cert: vec![],
            transcript: vec![],
        };
        assert_eq!(
            answer(&sign),
            DaemonResponse::Refused(RefusalCode::DaemonNotImplemented)
        );
        let unwrap = DaemonRequest::UnwrapStanza {
            cert: vec![],
            stanza: vec![],
        };
        assert_eq!(
            answer(&unwrap),
            DaemonResponse::Refused(RefusalCode::DaemonNotImplemented)
        );
    }
}
