# Server protocol boundary

The canonical versioned schema is shared with future clients at
`shared/proto/v1/obscura.proto`. This directory is reserved for server-only protocol tooling;
generated Rust code is kept in Cargo's build output rather than committed.
