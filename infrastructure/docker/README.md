# Docker development

Run `docker compose up --build` from the repository root after copying `.env.example` to `.env`.
PostgreSQL uses a named persistent volume. The API applies embedded SQLx migrations at startup and
does so only after the database is healthy. The runtime image executes as the unprivileged
`obscura` user. Set `POSTGRES_PASSWORD` outside the repository for anything beyond local-only use.
