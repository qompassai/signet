//! signetd binary: load custody material, bind the local socket,
//! serve.
//!
//! Configuration is by environment first, then the XDG config file
//! `$XDG_CONFIG_HOME/signet/signet.toml` (falling back to
//! `$HOME/.config/signet/signet.toml`), then compiled defaults
//! (Owner ruling 2026-12-15, reversing this daemon's original
//! environment-only design; the environment keeps winning wherever
//! it is set, and no CLI secrets exist):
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
//! The config file carries the same settings under the keys
//! `socket`, `ca_public_hex`, `holder_key_file`,
//! `recipient_key_file`, and `log_file`. It never holds key
//! *material* other than the CA public key: the holder and recipient
//! keys stay in their own 0600 files, named by path. A missing
//! config file is not an error; a present file must parse.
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

/// The XDG config file's contents: every key optional, absence means
/// "fall through to the next precedence level".
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    socket: Option<String>,
    ca_public_hex: Option<String>,
    holder_key_file: Option<String>,
    recipient_key_file: Option<String>,
    log_file: Option<String>,
}

/// Resolve the config file path: `$XDG_CONFIG_HOME/signet/signet.toml`,
/// the config home falling back to `$HOME/.config` when the variable
/// is unset or empty. `None` when neither variable names a home.
fn config_file_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    let non_empty = |value: Option<&str>| value.filter(|text| !text.is_empty()).map(PathBuf::from);
    let base = non_empty(xdg_config_home)
        .or_else(|| non_empty(home).map(|home| home.join(".config")))?;
    Some(base.join("signet").join("signet.toml"))
}

/// Parse config file text; malformed content is a startup error
/// naming the file, never a silent fall-through.
fn parse_file_config(text: &str) -> Result<FileConfig, String> {
    toml::from_str(text).map_err(|error| format!("signet.toml: {error}"))
}

/// Load the config file for this process: a missing file yields the
/// empty config (compiled defaults apply); a present file that
/// cannot be read or parsed is a startup error naming the path.
fn load_file_config() -> Result<FileConfig, String> {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    let Some(path) = config_file_path(xdg.as_deref(), home.as_deref()) else {
        return Ok(FileConfig::default());
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_file_config(&text).map_err(|error| format!("{}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(FileConfig::default()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// A required setting: the environment variable when set, else the
/// config file's key, else a startup error naming both routes.
fn required(
    env_name: &str,
    file_value: Option<&str>,
    file_key: &str,
) -> Result<String, String> {
    match env_required(env_name) {
        Ok(value) => Ok(value),
        Err(_) => match file_value.filter(|value| !value.is_empty()) {
            Some(value) => Ok(value.to_string()),
            None => Err(format!(
                "{env_name} is not set and signet.toml sets no {file_key}"
            )),
        },
    }
}

/// An optional setting: the environment variable when set, else the
/// config file's key, else `None`.
fn optional(env_name: &str, file_value: Option<&str>) -> Option<String> {
    std::env::var(env_name)
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| file_value.filter(|value| !value.is_empty()).map(str::to_string))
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

fn socket_path(file_socket: Option<&str>) -> Result<PathBuf, String> {
    if let Ok(path) = std::env::var("SIGNETD_SOCKET") {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = file_socket.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let runtime =
        std::env::var("XDG_RUNTIME_DIR").map_err(|_| "XDG_RUNTIME_DIR is not set".to_string())?;
    Ok(PathBuf::from(runtime).join("signetd.sock"))
}

fn run() -> Result<(), String> {
    let file = load_file_config()?;
    let ca_hex = required(
        "SIGNETD_CA_PUBLIC_HEX",
        file.ca_public_hex.as_deref(),
        "ca_public_hex",
    )?;
    let ca_vec = signet_format::hex_decode(&ca_hex, 32)
        .map_err(|_| "SIGNETD_CA_PUBLIC_HEX does not decode to 32 bytes".to_string())?;
    let ca_bytes: [u8; 32] = ca_vec
        .try_into()
        .map_err(|_| "SIGNETD_CA_PUBLIC_HEX length".to_string())?;
    let ca_public = CaPublic::from_bytes(&ca_bytes)
        .map_err(|e| format!("SIGNETD_CA_PUBLIC_HEX: {}", e.code.as_str()))?;

    let holder_path = required(
        "SIGNETD_HOLDER_KEY_FILE",
        file.holder_key_file.as_deref(),
        "holder_key_file",
    )?;
    let holder_raw = read_key_file(Path::new(&holder_path))?;
    let holder_bytes = key_bytes(&holder_raw, 32, "holder key file")?;
    let holder_seed: [u8; 32] = holder_bytes
        .try_into()
        .map_err(|_| "holder key file length".to_string())?;
    let holder = HolderKey::from_secret_bytes(&holder_seed);

    let recipient_path = required(
        "SIGNETD_RECIPIENT_KEY_FILE",
        file.recipient_key_file.as_deref(),
        "recipient_key_file",
    )?;
    let recipient_raw = read_key_file(Path::new(&recipient_path))?;
    let recipient_bytes = key_bytes(&recipient_raw, 96, "recipient key file")?;
    let recipient = RecipientKeypair::from_stored(&recipient_bytes[..32], &recipient_bytes[32..])
        .map_err(|e| format!("recipient key file: {}", e.code.as_str()))?;

    let log_path = optional("SIGNETD_LOG_FILE", file.log_file.as_deref()).map(PathBuf::from);

    let socket = socket_path(file.socket.as_deref())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_config_file_path_resolution() {
        assert_eq!(
            config_file_path(Some("/xdg"), Some("/h")),
            Some(PathBuf::from("/xdg/signet/signet.toml"))
        );
        assert_eq!(
            config_file_path(None, Some("/h")),
            Some(PathBuf::from("/h/.config/signet/signet.toml"))
        );
        assert_eq!(
            config_file_path(Some(""), Some("/h")),
            Some(PathBuf::from("/h/.config/signet/signet.toml"))
        );
        assert_eq!(config_file_path(None, None), None);
    }

    #[test]
    fn ok_parse_file_config_round_trip_and_refusals() {
        let parsed = parse_file_config(
            "socket = \"/run/signetd.sock\"\nholder_key_file = \"/keys/holder\"\n",
        )
        .expect("parse");
        assert_eq!(parsed.socket.as_deref(), Some("/run/signetd.sock"));
        assert_eq!(parsed.holder_key_file.as_deref(), Some("/keys/holder"));
        assert_eq!(parse_file_config("").expect("empty"), FileConfig::default());
        assert!(parse_file_config("socket = 42\n").is_err());
        assert!(parse_file_config("bogus_key = 1\n").is_err());
    }

    #[test]
    fn ok_required_falls_back_to_file_and_names_both_routes() {
        // A variable that cannot be set in this test process.
        let value = required("SIGNETD_DEFINITELY_UNSET_XDG7", Some("/keys/holder"), "holder_key_file")
            .expect("file fallback");
        assert_eq!(value, "/keys/holder");
        let error = required("SIGNETD_DEFINITELY_UNSET_XDG7", None, "holder_key_file")
            .expect_err("neither route set");
        assert!(error.contains("SIGNETD_DEFINITELY_UNSET_XDG7"), "{error}");
        assert!(error.contains("holder_key_file"), "{error}");
    }

    #[test]
    fn ok_optional_prefers_file_when_env_unset() {
        assert_eq!(
            optional("SIGNETD_DEFINITELY_UNSET_XDG7", Some("/var/log/signetd.log")),
            Some("/var/log/signetd.log".to_string())
        );
        assert_eq!(optional("SIGNETD_DEFINITELY_UNSET_XDG7", None), None);
        assert_eq!(optional("SIGNETD_DEFINITELY_UNSET_XDG7", Some("")), None);
    }
}
