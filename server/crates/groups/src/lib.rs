//! Group lifecycle domain boundary. Membership and ciphertext persistence are defined by
//! `server/migrations`; group key agreement remains an authenticated client-side protocol concern.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Admin,
    Member,
}
