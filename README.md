# Obscura

Obscura is a privacy-first encrypted messaging service foundation. Its server is a Rust workspace;
the client is an independent Tauri project. Server-side message content remains opaque
ciphertext. Client-side E2EE is a hard boundary, not functionality the server simulates.

## Repository layout

- `server/crates/`: API, auth, common protocol, crypto boundary, database, groups, and messaging crates.
- `server/migrations/`: versioned PostgreSQL schema and rollback SQL.
- `shared/proto/v1/`: versioned binary Protobuf wire contract.
- `client/`: Tauri v2 Windows/Android client.
- `infrastructure/`: Docker notes and development scripts.
- `docs/`: protocol and security notes.

## Requirements and local development

Install stable Rust (edition 2024) and Docker. Protobuf compiler is vendored through the Rust
build dependency. For local server development:

```sh
Copy-Item .env.example .env
docker compose up -d postgres
cargo run --manifest-path server/Cargo.toml -p obscura-api
```

The API applies embedded SQLx migrations on startup and listens on `127.0.0.1:8080` by default.

## Docker deployment

The default Compose stack contains PostgreSQL and the API, bound to localhost port `18080` (set
`API_PORT` to change it). For internet deployment, add the optional Nginx TLS reverse proxy with
`docker compose --profile tls up --build -d`; it requires valid
`infrastructure/tls/fullchain.pem` and `infrastructure/tls/privkey.pem` files. Do not expose the
API container directly to the internet. TLS proxy ports default to HTTP `8081` (redirects to HTTPS)
and HTTPS `8443`; set `HTTP_PORT`/`HTTPS_PORT` as needed.

On Windows PowerShell, create `.env`, edit the placeholder password, and start:

```powershell
Copy-Item .env.example .env
notepad .env
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

After installing a valid TLS certificate for the deployment hostname, start proxy with
`docker compose --profile tls up --build -d` and verify `https://<hostname>:8443/health/ready`.
The API itself is not TLS-terminated; TLS is handled by Nginx. Use external backups,
monitor certificate expiry, and protect the Compose host and `.env` file.

To build the Windows desktop client, install Node.js/npm, Rust MSVC, Visual Studio C++ Build Tools,
and WebView2 Runtime, then:

```powershell
cd client
npm install
npm run tauri build
```

The executable/bundles are produced under `client/src-tauri/target/release/bundle/`. For frontend
only, run `npm run build`. Android builds additionally require the Android SDK/NDK and Java; run
`npm run tauri android init` once, then `npm run tauri android build`.

The server workspace is at `server/Cargo.toml`; commands in the Makefile pass that manifest
explicitly. `cargo run --manifest-path server/Cargo.toml -p obscura-api` loads `.env` when present.

Database-backed integration tests require a separately provisioned PostgreSQL test database; they
are intentionally not part of the production Docker Compose stack.

## Tooling

`make setup`, `make build`, `make test`, `make lint`, `make format`, and Docker targets provide
standard workflows. `make migrate`/`make migrate-revert` use SQLx CLI (install with its Postgres
feature) when pointed at a database URL. Set
`DATABASE_URL` for database-backed execution. WebSocket protocol framing and present feature
coverage are described in [`docs/protocol.md`](docs/protocol.md).

## Current scope

Implemented: Rust workspace, config, SQLx migrations, Argon2id registration/login, opaque
revocable bearer sessions, per-process login throttling, binary WebSocket Protobuf envelopes,
health/readiness/metrics probes, public prekey registration and atomic one-time-prekey claims,
ciphertext-only direct/group relay, offline sync/acks, and basic group lifecycle operations.

Not yet implemented: client-side E2EE, key/prekey management APIs, group management endpoints,
production-grade distributed abuse controls, multi-instance WebSocket delivery, and independent
security review. The Docker configuration is a hardened deployment starting point, not a claim that
the messaging system or cryptography is production-ready. See [`docs/security.md`](docs/security.md).
