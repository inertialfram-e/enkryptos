use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 32;
pub const KEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("failed to derive vault key: {0}")]
    KeyDerivation(String),
    #[error("salt file I/O error at {path}: {source}")]
    SaltIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("corrupted salt file at {0}: expected {SALT_LEN} bytes")]
    InvalidSalt(PathBuf),
}

/// Companion salt path stored next to the SQLCipher database file (e.g., `vault.db.salt`).
pub fn salt_path_for(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".salt");
    PathBuf::from(os)
}

/// Generate a fresh 32-byte cryptographically random salt.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// Atomically persist a 32-byte salt file with restrictive `0600` permissions (write tmp + fsync + rename).
pub fn write_salt_file_atomic(vault_path: &Path, salt: &[u8; SALT_LEN]) -> Result<(), CryptoError> {
    use std::io::Write;

    let path = salt_path_for(vault_path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CryptoError::SaltIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);

    {
        let mut file = fs::File::create(&tmp_path).map_err(|source| CryptoError::SaltIo {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(salt).map_err(|source| CryptoError::SaltIo {
            path: tmp_path.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        file.sync_all().map_err(|source| CryptoError::SaltIo {
            path: tmp_path.clone(),
            source,
        })?;
    }

    fs::rename(&tmp_path, &path).map_err(|source| CryptoError::SaltIo {
        path: path.clone(),
        source,
    })?;

    Ok(())
}

/// Generate a fresh 32-byte cryptographically random salt and persist it with restrictive permissions.
pub fn create_salt_file(vault_path: &Path) -> Result<[u8; SALT_LEN], CryptoError> {
    let salt = generate_salt();
    write_salt_file_atomic(vault_path, &salt)?;
    Ok(salt)
}

/// Copy a vault's companion salt file atomically to a backup destination.
pub fn copy_salt_file(src_vault: &Path, dest_vault: &Path) -> Result<(), CryptoError> {
    let salt = read_salt_file(src_vault)?;
    write_salt_file_atomic(dest_vault, &salt)
}

/// Read an existing 32-byte salt from disk.
pub fn read_salt_file(vault_path: &Path) -> Result<[u8; SALT_LEN], CryptoError> {
    let path = salt_path_for(vault_path);
    let bytes = fs::read(&path).map_err(|source| CryptoError::SaltIo {
        path: path.clone(),
        source,
    })?;
    if bytes.len() != SALT_LEN {
        return Err(CryptoError::InvalidSalt(path));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes);
    Ok(salt)
}

/// Derive a 256-bit raw SQLCipher key using Argon2id (64 MiB RAM, 3 iterations, 1 lane).
/// Returns hex-encoded key wrapped in [`Zeroizing`] so memory is scrubbed on drop.
pub fn derive_sqlcipher_hex_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<String>, CryptoError> {
    let params = Params::new(65_536, 3, 1, Some(KEY_LEN))
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, raw_key.as_mut())
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;

    Ok(Zeroizing::new(hex::encode(*raw_key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_key_derivation_is_deterministic_and_salt_sensitive() {
        let salt_a = [7u8; SALT_LEN];
        let salt_b = [9u8; SALT_LEN];

        let k1 = derive_sqlcipher_hex_key(b"correct horse battery staple", &salt_a).unwrap();
        let k2 = derive_sqlcipher_hex_key(b"correct horse battery staple", &salt_a).unwrap();
        let k3 = derive_sqlcipher_hex_key(b"correct horse battery staple", &salt_b).unwrap();

        assert_eq!(k1.len(), 64);
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, *k3);
    }
}
