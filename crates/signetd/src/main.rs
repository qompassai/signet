//! signetd binary: load custody material, bind the local socket,
//! serve.
//!
//! Configuration is by environment only (no config file, no CLI
//! secrets):
//!
//! - `SIGNETD_SOCKET` — socket path (default
//!   `$XDG_RUNTIME_DIR/signetd.sock`); its parent directory is
//!   created 0700 if missing, and the socket itself is chmod 0600.
//! - `SIGNETD_CA_PUBLIC_HEX` — the pinned CA public key, 64 hex
//!   chars. The CA *seed* is never accepted here: the CA is offline.
//! - `SIGNETD_HOLDER_KEY_FILE` — holder seed: 32 raw bytes, or 64
//!   hex chars (an optional trailing newline is allowed).
//! - `SIGNETD_RECIPIENT_KEY_FILE` — recipient secret: 96 raw bytes
//!   (X25519 secret ‖ ML-KEM seed), or 192 hex chars.
//! - `SIGNETD_LOG_FILE` — act log path (optional).
//!
//! Key files are refused at startup if any group/other permission
//! bit is set: custody material does not sit in world-readable
//! files. Every startup failure is a named message on stderr and a
//! non-zero exit — the daemon never starts half-configured.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use signet_cert::{CaPublic, HolderKey};
use signet_kem::RecipientKeypair;
use signetd::{Daemon, serve};

fn env_required(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

/// Read a key file, enforcing the 0600 discipline: no group/other
/// permission bits at all.
fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{}: permissions {:o} too open — key files must be 0600",
            path.display(),
            mode & 0o777
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Interpret key-file bytes as raw bytes or as hex text.
fn key_bytes(raw: &[u8], expected: usize, what: &str) -> Result<Vec<u8>, String> {
    if raw.len() == expected {
        return Ok(raw.to_vec());
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| format!("{what}: not raw {expected} bytes and not hex text"))?;
    let text = text.trim();
    signet_format::hex_decode(text, expected)
        .map_err(|_| format!("{what}: hex does not decode to {expected} bytes"))
}

fn socket_path() -> Result<PathBuf, String> {
    if let Ok(path) = std::env::var("SIGNETD_SOCKET") {
        return Ok(PathBuf::from(path));
    }
    let runtime =
        std::env::var("XDG_RUNTIME_DIR").map_err(|_| "XDG_RUNTIME_DIR is not set".to_string())?;
    Ok(PathBuf::from(runtime).join("signetd.sock"))
}

fn run() -> Result<(), String> {
    let ca_hex = env_required("SIGNETD_CA_PUBLIC_HEX")?;
    let ca_vec = signet_format::hex_decode(&ca_hex, 32)
        .map_err(|_| "SIGNETD_CA_PUBLIC_HEX does not decode to 32 bytes".to_string())?;
    let ca_bytes: [u8; 32] = ca_vec
        .try_into()
        .map_err(|_| "SIGNETD_CA_PUBLIC_HEX length".to_string())?;
    let ca_public = CaPublic::from_bytes(&ca_bytes)
        .map_err(|e| format!("SIGNETD_CA_PUBLIC_HEX: {}", e.code.as_str()))?;

    let holder_path = env_required("SIGNETD_HOLDER_KEY_FILE")?;
    let holder_raw = read_key_file(Path::new(&holder_path))?;
    let holder_bytes = key_bytes(&holder_raw, 32, "holder key file")?;
    let holder_seed: [u8; 32] = holder_bytes
        .try_into()
        .map_err(|_| "holder key file length".to_string())?;
    let holder = HolderKey::from_secret_bytes(&holder_seed);

    let recipient_path = env_required("SIGNETD_RECIPIENT_KEY_FILE")?;
    let recipient_raw = read_key_file(Path::new(&recipient_path))?;
    let recipient_bytes = key_bytes(&recipient_raw, 96, "recipient key file")?;
    let recipient = RecipientKeypair::from_stored(&recipient_bytes[..32], &recipient_bytes[32..])
        .map_err(|e| format!("recipient key file: {}", e.code.as_str()))?;

    let log_path = std::env::var("SIGNETD_LOG_FILE").ok().map(PathBuf::from);

    let socket = socket_path()?;
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    if socket.exists() {
        std::fs::remove_file(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    }
    let listener = UnixListener::bind(&socket).map_err(|e| format!("bind: {e}"))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod socket: {e}"))?;

    eprintln!("signetd: serving on {}", socket.display());
    let mut daemon = Daemon::new(ca_public, holder, recipient, log_path);
    serve(&listener, &mut daemon).map_err(|e| format!("serve: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("signetd: {message}");
            ExitCode::FAILURE
        }
    }
}
