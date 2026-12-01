# Obscura wire protocol v1

All application requests and responses use the `Envelope` in `shared/proto/v1/obscura.proto`,
encoded directly as Protobuf binary bytes (prost/proto3 wire format). WebSocket application
frames must be binary. Text frames are rejected. The HTTP surface is limited to WebSocket
establishment and `/health/live` / `/health/ready` probes; there are no JSON application APIs.

## Envelope and compatibility

Every envelope contains `protocol_version = 1`, a caller-generated non-empty request ID of at
most 32 bytes, and exactly one payload. Responses echo the request ID. Errors carry a stable
machine-readable `code`, safe human-readable `message`, and `retryable`. Unknown protobuf fields
are ignored by protobuf implementations. Add fields with new field numbers; never reuse or
renumber tags. Breaking protocol changes require a new version and an explicit negotiation path.
The current server rejects unsupported versions rather than guessing.

Each WebSocket frame is exactly one encoded envelope, without an additional length prefix. The
server limits inbound frame sizes via `MAX_PROTO_FRAME_BYTES` (default 65,536 bytes). Malformed,
empty, oversized, payload-less, and unsupported-version frames receive a safe error where a
request ID can be recovered; the server never logs frame bodies.

## Message flow

Registration and login return an opaque random bearer token. On reconnect send
`AuthenticateRequest`; authenticated operations include direct chat, `SendMessageRequest`,
`SyncRequest`, `AckRequest`, `SyncGroupEventsRequest`, device registration, prekey bundle retrieval,
group lifecycle requests, and `LogoutRequest`. Pending messages remain available until acknowledged, so
reconnect retries may deliver duplicates and clients must deduplicate by message UUID. Sync claims
messages transactionally for delivery, with a lease timeout for crashed consumers; `AckRequest`
marks them delivered and read and clears the claim. The bearer
token should be held by the client only in memory
or OS-backed secure storage. Use TLS (`wss://`) in deployed environments.
For reconnect authentication, the `AuthResponse` confirms the user and expiration but leaves
`access_token` empty; registration and login responses contain the newly issued token.

Direct conversation creation and group lifecycle requests return typed IDs and membership events.
Group metadata and membership events do not contain plaintext names, keys, or message content;
they carry only opaque metadata ciphertext and authenticated membership facts. A client must use
the event to trigger its own established group-key rotation protocol. Unsolicited delivery events
use an opaque event request ID and must be treated as notifications, not request responses.

Authenticated clients can register a device with public identity key, signed prekey, and up to
1,000 one-time prekeys, then request a peer's public prekey bundle. Bundle retrieval claims an
available one-time prekey atomically; the field is empty when none remain. These fields are
public-only. Client-side validation of signatures, identity trust, key transparency, and the
cryptographic handshake is mandatory and is not performed by this relay foundation.

Message ciphertext is opaque to this service and is stored as bytes. The service does not have
the code or key material required to decrypt. The future client must implement the selected,
audited E2EE protocol, local key generation, identity verification, prekey lifecycle, group key
updates, forward secrecy, and post-compromise recovery. Server-held public prekeys are metadata,
not a replacement for an established client protocol.

## Current limitations

This v1 foundation currently implements auth, direct conversation creation, private conversation
message writes/sync/acks, bounded online delivery, encrypted group metadata/member lifecycle
operations, durable group-event cursors, public identity/prekey registration and bundle retrieval,
and basic health checks. It does not yet provide per-device delivery fanout, shared WebSocket
delivery across horizontally scaled instances, or a mature distributed rate limiter. The in-memory
login limiter is per instance. Conversation history and group event cursors are available per
conversation/group; pending sync is bounded and lease-based. These are not represented as complete.
