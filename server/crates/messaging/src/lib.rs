//! Message relay validation. The service accepts opaque ciphertext only; it has no decrypt API.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CiphertextError {
    #[error("ciphertext is empty")]
    Empty,
    #[error("ciphertext exceeds the configured maximum")]
    TooLarge,
}

pub fn validate_ciphertext(ciphertext: &[u8], max_bytes: usize) -> Result<(), CiphertextError> {
    if ciphertext.is_empty() {
        return Err(CiphertextError::Empty);
    }
    if ciphertext.len() > max_bytes {
        return Err(CiphertextError::TooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_opaque_ciphertext_limits() {
        assert_eq!(validate_ciphertext(&[], 8), Err(CiphertextError::Empty));
        assert_eq!(
            validate_ciphertext(&[0; 9], 8),
            Err(CiphertextError::TooLarge)
        );
        assert_eq!(validate_ciphertext(&[0; 8], 8), Ok(()));
    }
}
