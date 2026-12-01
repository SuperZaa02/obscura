$ErrorActionPreference = "Stop"
if (-not $env:DATABASE_URL) {
    throw "Set DATABASE_URL before running migrations."
}
cargo run --manifest-path server/Cargo.toml -p obscura-api
