//! Password hashing and opaque session-token primitives. Private keys are not handled here.

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
}

pub fn verify_password(password: &str, encoded_hash: &str) -> bool {
    PasswordHash::new(encoded_hash).ok().is_some_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

/// Returns a 256-bit URL-safe bearer token and the SHA-256 digest for database storage.
pub fn new_session_token() -> (String, [u8; 32]) {
    let mut raw = [0_u8; 32];
    OsRng.fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(token.as_bytes()).into();
    (token, digest)
}

pub fn digest_session_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_is_argon2id_and_round_trips() {
        let hash = hash_password("not-a-real-password").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("not-a-real-password", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn sessions_only_expose_a_digest_for_storage() {
        let (token, digest) = new_session_token();
        assert_eq!(token.len(), 43);
        assert_eq!(digest, digest_session_token(&token));
        assert_ne!(digest.as_slice(), token.as_bytes());
    }
}
