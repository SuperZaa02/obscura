# SQLx migrations

`0001_initial.up.sql` and `0001_initial.down.sql` are a reversible SQLx migration pair.
The API embeds and applies pending migrations at startup. The migration creates only public key
material, ciphertext, delivery metadata, and operational data; it has no private-key or plaintext
message columns.

Integration-test database provisioning is intentionally kept outside the production Docker Compose
stack. Use a separately managed, disposable PostgreSQL instance when running database integration
tests; never point tests at a production database.
