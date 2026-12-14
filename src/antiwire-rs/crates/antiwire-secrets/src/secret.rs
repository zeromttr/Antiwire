use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// In-memory secret byte buffer that zeroizes on drop.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Takes ownership of `value`'s buffer. The `String` is not left allocated.
    #[must_use]
    pub fn from_string(value: String) -> Self {
        Self::new(value.into_bytes())
    }

    /// Views the secret as UTF-8.
    ///
    /// # Errors
    ///
    /// Returns an error when the buffer is not valid UTF-8.
    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.inner)
    }

    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }
}

/// Compares in time that depends only on the lengths, which are not secret.
impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.inner.ct_eq(&other.inner).into()
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;

    #[test]
    fn equal_only_with_the_same_bytes_and_length() {
        let secret = SecretBytes::new(b"token".to_vec());
        assert_eq!(secret, SecretBytes::from_string("token".to_owned()));
        assert_ne!(secret, SecretBytes::new(b"tokeN".to_vec()));
        assert_ne!(secret, SecretBytes::new(b"token!".to_vec()));
        assert_ne!(secret, SecretBytes::default());
        assert_eq!(SecretBytes::default(), SecretBytes::default());
    }

    #[test]
    fn debug_output_hides_the_bytes() {
        let secret = SecretBytes::new(b"token".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretBytes([redacted])");
    }
}
