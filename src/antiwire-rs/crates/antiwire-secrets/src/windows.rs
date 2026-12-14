#![allow(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::windows::{fs::OpenOptionsExt as _, io::AsRawHandle as _};
use std::path::PathBuf;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, GetFileInformationByHandle, WRITE_DAC,
};

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CryptProtectData, CryptUnprotectData,
};
use windows::core::PCWSTR;
use zeroize::{Zeroize, Zeroizing};

use crate::acl::restrict_private_file;
use crate::error::KeyStoreError;
use crate::keystore::{KeyStore, ensure_parent_dir, validate_key_length};
use crate::secret::SecretBytes;

/// Whether `file` is reached only by the name it was opened with: not a
/// reparse point, and with no second hard link another name could reach it
/// through.
///
/// # Errors
///
/// When the handle's file information cannot be read.
pub fn is_single_link_file(file: &fs::File) -> std::io::Result<bool> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: GetFileInformationByHandle (Microsoft Learn) borrows the live
    // file handle and writes to a full-sized, exclusive output structure.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &raw mut info) }?;
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 && info.nNumberOfLinks == 1)
}

/// Owns a successful `CryptProtectData` or `CryptUnprotectData` output (Microsoft Learn).
struct DpapiOutput(CRYPT_INTEGER_BLOB);

impl DpapiOutput {
    fn bytes(&mut self) -> Result<&mut [u8], KeyStoreError> {
        let len = self.0.cbData as usize;
        if self.0.pbData.is_null() || len == 0 || len > isize::MAX as usize {
            return Err(KeyStoreError::Dpapi("invalid DPAPI output".to_owned()));
        }
        // SAFETY: DPAPI returned this owned allocation of cbData initialized bytes.
        // The exclusive borrow ends before LocalFree and cannot outlive this owner.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.0.pbData, len) })
    }
}

impl Drop for DpapiOutput {
    fn drop(&mut self) {
        if let Ok(bytes) = self.bytes() {
            bytes.zeroize();
        }
        // SAFETY: DPAPI transfers ownership on success. LocalFree accepts null
        // and this is the only release of its output allocation.
        let result = unsafe { LocalFree(Some(HLOCAL(self.0.pbData.cast()))) };
        debug_assert!(result.0.is_null());
    }
}

/// Stores the database key encrypted with DPAPI (`LocalMachine` scope).
pub struct WindowsDpapiKeyProvider {
    key_path: PathBuf,
}

impl WindowsDpapiKeyProvider {
    pub fn new(key_path: impl Into<PathBuf>) -> Self {
        Self {
            key_path: key_path.into(),
        }
    }

    fn read_error(&self, source: std::io::Error) -> KeyStoreError {
        if source.kind() == std::io::ErrorKind::PermissionDenied {
            KeyStoreError::AccessDenied {
                path: self.key_path.display().to_string(),
            }
        } else {
            KeyStoreError::Read {
                path: self.key_path.display().to_string(),
                source,
            }
        }
    }

    fn write_error(&self, source: std::io::Error) -> KeyStoreError {
        if source.kind() == std::io::ErrorKind::PermissionDenied {
            KeyStoreError::AccessDenied {
                path: self.key_path.display().to_string(),
            }
        } else {
            KeyStoreError::Write {
                path: self.key_path.display().to_string(),
                source,
            }
        }
    }

    fn protect(key: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(key.len())
                .map_err(|_| KeyStoreError::Dpapi("key is too large for DPAPI".to_owned()))?,
            pbData: key.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `input` references `key` for the duration of the call. On success, DPAPI returns
        // a valid output allocation that is copied before being released with `LocalFree`.
        unsafe {
            CryptProtectData(
                &raw const input,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_LOCAL_MACHINE,
                &raw mut output,
            )
        }
        .map_err(|err| KeyStoreError::Dpapi(err.to_string()))?;
        Ok(DpapiOutput(output).bytes()?.to_vec())
    }

    fn unprotect(encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(encrypted.len()).map_err(|_| {
                KeyStoreError::Dpapi("encrypted key is too large for DPAPI".to_owned())
            })?,
            pbData: encrypted.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `input` references `encrypted` for the duration of the call. On success, DPAPI
        // returns a valid output allocation that is copied before being released with `LocalFree`.
        unsafe { CryptUnprotectData(&raw const input, None, None, None, None, 0, &raw mut output) }
            .map_err(|err| KeyStoreError::Dpapi(err.to_string()))?;
        Ok(Zeroizing::new(DpapiOutput(output).bytes()?.to_vec()))
    }
}

// A protected 32-byte key is normally only a few hundred bytes.
const MAX_BLOB: u64 = 64 * 1024;

impl KeyStore for WindowsDpapiKeyProvider {
    fn load_key(&self) -> Result<Option<SecretBytes>, KeyStoreError> {
        // CreateFileW (Microsoft Learn): open the leaf itself. Repair the legacy
        // DACL and read ciphertext on the very same exclusive handle.
        let file = match fs::OpenOptions::new()
            .read(true)
            .access_mode((FILE_GENERIC_READ | WRITE_DAC).0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .share_mode(0)
            .open(&self.key_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(self.read_error(error)),
        };
        if !is_single_link_file(&file).map_err(|error| self.read_error(error))? {
            return Err(KeyStoreError::InsecurePermissions);
        }
        restrict_private_file(&file).map_err(|source| KeyStoreError::Acl {
            path: self.key_path.display().to_string(),
            source,
        })?;
        let mut encrypted = Vec::new();
        file.take(MAX_BLOB + 1)
            .read_to_end(&mut encrypted)
            .map_err(|source| self.read_error(source))?;
        if encrypted.len() as u64 > MAX_BLOB {
            return Err(KeyStoreError::InvalidKeyLength);
        }

        let mut key = Self::unprotect(&encrypted)?;
        validate_key_length(&key)?;
        Ok(Some(SecretBytes::new(std::mem::take(&mut *key))))
    }

    fn save_key(&self, key: &[u8]) -> Result<(), KeyStoreError> {
        validate_key_length(key)?;
        ensure_parent_dir(&self.key_path)?;
        let encrypted = Self::protect(key)?;
        crate::write_private_file(&self.key_path, &encrypted, restrict_private_file)
            .map_err(|source| self.write_error(source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_outputs_are_rejected_without_creating_a_slice() {
        assert!(DpapiOutput(CRYPT_INTEGER_BLOB::default()).bytes().is_err());
        assert!(WindowsDpapiKeyProvider::unprotect(b"invalid").is_err());
    }

    #[test]
    fn keys_round_trip_and_saving_replaces_a_link_without_writing_through() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let provider = WindowsDpapiKeyProvider::new(&path);
        assert!(provider.load_key().unwrap().is_none());
        let key = [3; crate::DB_KEY_LEN];
        provider.save_key(&key).unwrap();
        assert_eq!(provider.load_key().unwrap().unwrap().expose_secret(), key);
        let alias = dir.path().join("alias");
        fs::hard_link(&path, &alias).unwrap();
        let original = fs::read(&alias).unwrap();
        assert!(matches!(
            provider.load_key(),
            Err(KeyStoreError::InsecurePermissions)
        ));
        provider.save_key(&key).unwrap();
        assert_eq!(fs::read(&alias).unwrap(), original);
        assert_eq!(provider.load_key().unwrap().unwrap().expose_secret(), key);
    }
}
