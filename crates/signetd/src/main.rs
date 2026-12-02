//! signetd binary entry point (SCAFFOLD, tranche 1).
//!
//! The real daemon (tranche 2) binds a per-user local socket under
//! the OS runtime directory, enforces peer credentials, and serves
//! [`signetd::answer`] — see the crate docs. This scaffold exists so
//! the binary target builds and so any premature invocation fails
//! loudly with the named refusal instead of silently doing nothing.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "signetd: daemon_not_implemented — tranche-1 scaffold; the socket server is tranche 2"
    );
    ExitCode::FAILURE
}
