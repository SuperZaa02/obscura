FROM rust:1-bookworm AS builder
WORKDIR /src
COPY server ./server
COPY shared ./shared
RUN cargo build --locked --manifest-path server/Cargo.toml --release -p obscura-api

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home obscura
WORKDIR /app
COPY --from=builder /src/server/target/release/obscura-api /usr/local/bin/obscura-api
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/obscura-api"]
