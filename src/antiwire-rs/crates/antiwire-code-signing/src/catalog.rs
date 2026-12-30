//! Finding the catalog that lists a file.
//!
//! Windows signs many programs of its own by listing their hashes in a signed catalog, and
//! leaves the files themselves unsigned. An app package brings such a catalog of its own.

#![allow(unsafe_code)]

use std::path::Path;

use data_encoding::HEXUPPER;
use windows::Win32::Foundation::{ERROR_BAD_EXE_FORMAT, ERROR_NOT_FOUND, GetLastError};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::WinTrust::DRIVER_ACTION_VERIFY;
use windows::core::w;

use crate::local_file::LocalFile;
use crate::{struct_size, wide};

/// A file's entry in a catalog on this computer.
///
/// That a catalog lists the file is no proof of anything until the catalog is verified.
pub(crate) struct CatalogEntry<'file> {
    pub(crate) file: &'file LocalFile,
    /// The catalog's path, NUL-terminated.
    pub(crate) catalog: Vec<u16>,
    /// What the file is listed under, its hash in hexadecimal, NUL-terminated.
    pub(crate) tag: Vec<u16>,
    /// The hash of `file`. A check of the entry goes by this and does not read the file again.
    pub(crate) hash: Vec<u8>,
    /// What the hash was made with, which a check of the entry needs.
    pub(crate) administrator: CatalogAdministrator,
}

impl<'file> CatalogEntry<'file> {
    /// The first installed catalog that lists `file`, and `None` when none does. The error
    /// says only that Windows could not tell.
    ///
    /// Reads the whole file. Catalogs that list files by SHA-1 alone are not found: those of
    /// every Windows this runs on list them by SHA-256.
    pub(crate) fn find(file: &'file LocalFile) -> windows::core::Result<Option<Self>> {
        let administrator = CatalogAdministrator::acquire()?;
        let Some(hash) = administrator.hash(file)? else {
            return Ok(None);
        };
        let catalog = administrator.catalog_listing(&hash)?;
        Ok(catalog.map(|catalog| Self::new(file, catalog, hash, administrator)))
    }

    /// The entry `file` has to have in the catalog at `catalog`, which is not looked into.
    /// `None` for a file that has no hash and so can be in none.
    pub(crate) fn expected_in(
        catalog: &Path,
        file: &'file LocalFile,
    ) -> windows::core::Result<Option<Self>> {
        let administrator = CatalogAdministrator::acquire()?;
        let hash = administrator.hash(file)?;
        Ok(hash.map(|hash| Self::new(file, wide(catalog), hash, administrator)))
    }

    fn new(
        file: &'file LocalFile,
        catalog: Vec<u16>,
        hash: Vec<u8>,
        administrator: CatalogAdministrator,
    ) -> Self {
        Self {
            file,
            catalog,
            tag: HEXUPPER.encode(&hash).encode_utf16().chain([0]).collect(),
            hash,
            administrator,
        }
    }
}

/// An open handle to the catalogs installed on this computer.
pub(crate) struct CatalogAdministrator(isize);

impl CatalogAdministrator {
    /// <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminacquirecontext2>
    fn acquire() -> windows::core::Result<Self> {
        let mut handle = 0;
        let subsystem = DRIVER_ACTION_VERIFY;
        // The page advises leaving the algorithm to Windows, but the default it names is SHA-1.
        // SAFETY: the pointers are to locals and to a constant, all valid for the call, and no
        // policy is given.
        unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut handle,
                Some(&raw const subsystem),
                w!("SHA256"),
                None,
                None,
            )
        }?;
        Ok(Self(handle))
    }

    /// The handle, for as long as `self` lives.
    pub(crate) fn handle(&self) -> isize {
        self.0
    }

    /// The hash catalogs list `file` by. For a program it leaves out where a signature goes,
    /// and one too damaged to tell where that is has none.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadmincalchashfromfilehandle2>
    fn hash(&self, file: &LocalFile) -> windows::core::Result<Option<Vec<u8>>> {
        let calculate = |buffer: Option<*mut u8>, size: &mut u32| {
            // SAFETY: both handles are open for the call, and `size` holds the length of the
            // buffer, or the buffer is absent.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(self.0, file.handle(), size, buffer, None)
            }
        };
        let mut size = 0;
        calculate(None, &mut size)?;
        let mut hash = vec![0; usize::try_from(size)?];
        match calculate(Some(hash.as_mut_ptr()), &mut size) {
            Err(error) if error.code() == ERROR_BAD_EXE_FORMAT.to_hresult() => return Ok(None),
            calculated => calculated?,
        }
        hash.truncate(usize::try_from(size)?);
        Ok(Some(hash))
    }

    /// The path of the first catalog that lists `hash`, NUL-terminated.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminenumcatalogfromhash>
    fn catalog_listing(&self, hash: &[u8]) -> windows::core::Result<Option<Vec<u16>>> {
        // SAFETY: the handle is open and the binding passes the hash's length. No earlier
        // catalog is given, so the search starts at the first.
        let catalog = unsafe { CryptCATAdminEnumCatalogFromHash(self.0, hash, None, None) };
        if catalog == 0 {
            // SAFETY: reads a value of the calling thread and has no requirements.
            let error = unsafe { GetLastError() };
            return if error == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(error.into())
            };
        }
        let mut information = CATALOG_INFO {
            cbStruct: struct_size::<CATALOG_INFO>(),
            ..CATALOG_INFO::default()
        };
        // <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatcataloginfofromcontext>
        // SAFETY: `catalog` is open, and the structure has its size set and outlives the call.
        let read = unsafe { CryptCATCatalogInfoFromContext(catalog, &raw mut information, 0) };
        // <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminreleasecatalogcontext>
        // SAFETY: `catalog` came from this handle, is released once, and is not used again. All
        // that failing could mean is that there was nothing to release.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.0, catalog, 0) };
        read?;
        let path = information.wszCatalogFile;
        let path = path.split(|&unit| unit == 0).next().unwrap_or(&path);
        Ok(Some(path.iter().copied().chain([0]).collect()))
    }
}

impl Drop for CatalogAdministrator {
    fn drop(&mut self) {
        // <https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminreleasecontext>
        // SAFETY: the handle is open and nothing uses it any more. All that failing could mean
        // is that there was nothing to release.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}
