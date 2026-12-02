//! The bootstrap admin credential until E02 (arch-epic E01 AD-43).
//!
//! First start on SQLite: one `osr_` token (256 random bits, base64url) is
//! generated, written to `{data}/bootstrap-admin.token` (0600), and only its
//! SHA-256 is stored. Logs show its path and `osr_…<last4>` only. With
//! `bootstrap.admin_token_file` (required on Postgres) the operator's token
//! is used, and should be readable by its owner only (0600): a looser mode
//! is logged as a warning. Each start makes the token in use the only
//! stored credential, so replacing the file and restarting revokes the old
//! token.

use base64::Engine;
use openseat_telemetry::redact_token;
use registry_store::{BootstrapAdmin, BootstrapRepo};
use registry_types::id::RowId;
use registry_types::{Error, Millis, RegistryCode};
use sha2::{Digest as _, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const TOKEN_PREFIX: &str = "osr_";

/// Lowercase hex SHA-256 of a token.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn config_error(message: String) -> Error {
    Error::new(RegistryCode::ConfigInvalid, message.clone())
        .with_detail(serde_json::json!({ "key": "bootstrap.admin_token_file", "problem": message }))
}

fn new_token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| config_error(format!("no randomness for the admin token: {e}")))?;
    Ok(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

fn read_token(path: &Path) -> Result<String, Error> {
    let t = std::fs::read_to_string(path)
        .map_err(|e| config_error(format!("cannot read {}: {e}", path.display())))?;
    let t = t.trim().to_owned();
    if !t.starts_with(TOKEN_PREFIX) || t.len() < TOKEN_PREFIX.len() + 32 {
        return Err(config_error(format!(
            "{} does not hold an osr_ token of at least 32 characters",
            path.display()
        )));
    }
    Ok(t)
}

/// Warns when an operator's token file is readable or writable by others.
fn warn_if_not_private(path: &Path) {
    #[cfg(unix)]
    if let Some(mode) = loose_mode(path) {
        tracing::warn!(
            path = %path.display(),
            mode = %format!("{mode:o}"),
            "the bootstrap admin token file is not private: run chmod 600 on it"
        );
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The file's permission bits when group or others have any access.
#[cfg(unix)]
pub fn loose_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

fn write_private(path: &Path, token: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(token.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

/// Makes sure an admin credential exists; returns the token file in use.
pub async fn ensure<S: BootstrapRepo>(
    store: &S,
    data_dir: &Path,
    configured: Option<&Path>,
    now: Millis,
) -> Result<PathBuf, Error> {
    let path = configured
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("bootstrap-admin.token"));
    let token = if path.exists() {
        if configured.is_some() {
            warn_if_not_private(&path);
        }
        read_token(&path)?
    } else if configured.is_some() {
        return Err(config_error(format!("{} does not exist", path.display())));
    } else if store.bootstrap_admin_count().await? > 0 {
        tracing::warn!(
            path = %path.display(),
            "the bootstrap admin token file is gone; the stored credential still works but cannot be shown again"
        );
        return Ok(path);
    } else {
        let token = new_token()?;
        write_private(&path, &token)
            .map_err(|e| config_error(format!("cannot write {}: {e}", path.display())))?;
        tracing::info!(
            path = %path.display(),
            token = %redact_token(&token),
            "generated the bootstrap admin token"
        );
        token
    };
    // The token in use becomes the only credential: a replaced token file
    // revokes the token it held.
    store
        .replace_bootstrap_admin(&BootstrapAdmin {
            id: RowId::new(),
            created_at: now,
            token_hash: token_hash(&token),
            hint: redact_token(&token),
        })
        .await?;
    Ok(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_token_file_others_can_read_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("t");
        std::fs::write(&f, "x").unwrap();
        for (mode, loose) in [
            (0o600, false),
            (0o400, false),
            (0o640, true),
            (0o644, true),
            (0o606, true),
        ] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(loose_mode(&f), loose.then_some(mode), "{mode:o}");
        }
    }
}
