# Security boundaries and status

- Passwords are Argon2id-hashed with a fresh random salt; plaintext passwords are never stored.
- Argon2id hashing and verification run on Tokio's blocking pool so password work does not stall
  asynchronous network tasks.
- Session tokens contain 256 bits of OS CSPRNG entropy. PostgreSQL stores only the SHA-256 token
  digest. Sessions expire and can be revoked.
- Message bodies are non-empty bounded opaque ciphertext bytes. No server-side decryption exists.
- Offline synchronization claims pending delivery rows transactionally with a bounded payload and
  a lease timeout; clients should still deduplicate by message UUID and acknowledge after local
  persistence/read handling.
- Offline synchronization claims pending delivery rows in a transaction; clients should still
  deduplicate by message UUID and acknowledge after local persistence/read handling.
- Identity keys, signed prekeys, and one-time prekeys are intended to hold public material only.
  Private key generation and storage belong exclusively to the future client.
- The server atomically claims one-time prekeys but does not validate their cryptographic
  signatures or assert identity authenticity; clients must verify signatures and trust context.
- Never enable SQL statement logging with bound values or log Protobuf payloads, since login frames
  contain passwords and auth responses contain bearer tokens.
- Use TLS termination, secret-managed database credentials, firewalling, backups, and key rotation
  before any public deployment. `.env.example` contains development values only.
- The repository's live integration suite must be run against PostgreSQL before a release; local
  unit tests do not establish database migration or transaction correctness.

The current login limiter is process-local, not suitable as the only production abuse control in a
multi-instance deployment. Each authenticated operation revalidates its session against the
database so expiration and revocation apply to existing WebSocket connections. E2EE security is not established until the client integrates a reviewed
Signal-compatible or MLS implementation and passes independent cryptographic review.
