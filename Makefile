.PHONY: setup dev build test lint format bench migrate migrate-revert docker-up docker-down docker-logs

setup:
	@if [ ! -f .env ]; then cp .env.example .env; else echo ".env already exists; leaving it unchanged."; fi

dev:
	cargo run --manifest-path server/Cargo.toml -p obscura-api

build:
	cargo build --manifest-path server/Cargo.toml --workspace --release

test:
	cargo test --manifest-path server/Cargo.toml --workspace

lint:
	cargo clippy --manifest-path server/Cargo.toml --workspace --all-targets -- -D warnings

format:
	cargo fmt --manifest-path server/Cargo.toml --all -- --check

bench:
	cargo bench --manifest-path server/Cargo.toml -p obscura-api --bench protocol

migrate:
	sqlx migrate run --source server/migrations

migrate-revert:
	sqlx migrate revert --source server/migrations

docker-up:
	docker compose --profile tls up --build -d postgres api proxy

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f api postgres
