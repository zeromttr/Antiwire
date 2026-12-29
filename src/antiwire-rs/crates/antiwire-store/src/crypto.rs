//! Application-level encryption for sensitive settings fields.

use antiwire_secrets::SecretBytes;
use data_encoding::BASE64;
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::error::{Result, StoreError};

/// Starts every encrypted value, whatever its version.
const ENCRYPTED_PREFIX: &str = "enc:v";
const V2_PREFIX: &str = "enc:v2:";
const GCM_NONCE_LEN: usize = 12;

/// Encrypts plaintext as an authenticated, versioned AES-256-GCM record.
pub(crate) fn encrypt_field(plaintext: &str, key: &SecretBytes) -> Result<String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }

    let mut nonce = [0; GCM_NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| StoreError::Crypto("secure random source failed".into()))?;
    let mut ciphertext = Zeroizing::new(plaintext.as_bytes().to_vec());
    gcm_key(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut *ciphertext,
        )
        .map_err(|_| StoreError::Crypto("encrypt failed".into()))?;
    let mut payload = nonce.to_vec();
    payload.extend_from_slice(&ciphertext);
    Ok(format!("{V2_PREFIX}{}", BASE64.encode(&payload)))
}

/// Decrypts a field; returns plaintext for legacy unencrypted values.
///
/// A version this build does not know is an error: passed on as plaintext, the
/// encrypted text would be sent to a service as its API key.
pub(crate) fn decrypt_field(value: &str, key: &SecretBytes) -> Result<String> {
    if value.is_empty() {
        return Ok(String::new());
    }

    if let Some(encoded) = value.strip_prefix(V2_PREFIX) {
        return decrypt_v2(encoded, key);
    }
    if value.starts_with(ENCRYPTED_PREFIX) {
        return Err(StoreError::Crypto("unknown encryption version".into()));
    }
    Ok(value.to_owned())
}

fn decrypt_v2(encoded: &str, key: &SecretBytes) -> Result<String> {
    let mut payload = Zeroizing::new(base64_decode(encoded)?);
    let (nonce, ciphertext) = payload
        .split_at_mut_checked(GCM_NONCE_LEN)
        .ok_or_else(|| StoreError::Crypto("encrypted payload too short".into()))?;
    let plain = gcm_key(key)?
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce)
                .map_err(|_| StoreError::Crypto("invalid nonce".into()))?,
            Aad::empty(),
            ciphertext,
        )
        .map_err(|_| StoreError::Crypto("authentication failed".into()))?;
    std::str::from_utf8(plain)
        .map(str::to_owned)
        .map_err(|_| StoreError::Crypto("invalid utf8".into()))
}

fn gcm_key(key: &SecretBytes) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, field_key(key.expose_secret()).as_ref())
        .map(LessSafeKey::new)
        .map_err(|_| StoreError::Crypto("invalid cipher key".into()))
}

fn field_key(master: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = [0_u8; 32];
    let len = master.len().min(32);
    out[..len].copy_from_slice(&master[..len]);
    Zeroizing::new(out)
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(text.as_bytes())
        .map_err(|error| StoreError::Crypto(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; 32])
    }

    #[test]
    fn reads_existing_v2_record() {
        // Independent AES-256-GCM vector with a 12-byte nonce of 0x03.
        let record = "enc:v2:AwMDAwMDAwMDAwMDUZHTIylNPTAfNFHcL9C8VAIvgew9jrCFUXM=";
        assert_eq!(decrypt_field(record, &key(7)).unwrap(), "top secret");
    }

    #[test]
    fn v2_round_trip() {
        let encrypted = encrypt_field("top secret", &key(7)).expect("encrypt");
        assert!(encrypted.starts_with(V2_PREFIX));
        assert_eq!(
            decrypt_field(&encrypted, &key(7)).expect("decrypt"),
            "top secret"
        );
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let encrypted = encrypt_field("top secret", &key(7)).expect("encrypt");
        assert!(decrypt_field(&encrypted, &key(8)).is_err());

        let mut payload = base64_decode(encrypted.strip_prefix(V2_PREFIX).unwrap()).unwrap();
        *payload.last_mut().unwrap() ^= 1;
        let tampered = format!("{V2_PREFIX}{}", BASE64.encode(&payload));
        assert!(decrypt_field(&tampered, &key(7)).is_err());
    }

    #[test]
    fn reads_plaintext_but_not_an_unknown_version() {
        assert!(decrypt_field("enc:v1:c2VjcmV0", &key(7)).is_err());
        assert_eq!(
            decrypt_field("not encrypted", &key(7)).expect("plaintext"),
            "not encrypted"
        );
    }
}
