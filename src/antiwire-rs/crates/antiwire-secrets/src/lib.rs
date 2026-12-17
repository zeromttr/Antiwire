//! Secure key storage and zeroized secret types.

mod acl;
mod error;
mod group;
mod keystore;
mod private_file;
mod secret;
#[cfg(any(unix, test, feature = "test-support"))]
mod unix;

#[cfg(windows)]
mod windows;

pub use acl::{
    is_privileged_owner, restrict_dir_to_owner_and_admins, restrict_private_file,
    restrict_to_owner_and_admins,
};
pub use error::KeyStoreError;
pub use group::GroupAccess;
#[cfg(unix)]
pub use group::group_id;
#[cfg(windows)]
pub use group::restrict_to_admins_and_group;
pub use keystore::{DB_KEY_LEN, KeyStore};
pub use private_file::{rename_retrying, write_private_file, write_private_stream};
pub use secret::SecretBytes;
#[cfg(any(unix, test, feature = "test-support"))]
pub use unix::UnixSecureFileKeyProvider;

#[cfg(windows)]
pub use windows::{WindowsDpapiKeyProvider, is_single_link_file};
