//! Cryptographic boundary for server-held public material.
//!
//! This crate intentionally does not implement a ratchet, key agreement, or message decryption.
//! The future client must use a reviewed Signal-compatible or MLS implementation and keep private
//! keys in OS-backed secure storage. The server may validate and persist public keys and ciphertext
//! envelopes, but it must never receive private keys or plaintext.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMaterial {
    PublicIdentity,
    SignedPrekey,
    OneTimePrekey,
    Ciphertext,
}

pub fn is_server_safe(material: KeyMaterial) -> bool {
    matches!(
        material,
        KeyMaterial::PublicIdentity
            | KeyMaterial::SignedPrekey
            | KeyMaterial::OneTimePrekey
            | KeyMaterial::Ciphertext
    )
}
