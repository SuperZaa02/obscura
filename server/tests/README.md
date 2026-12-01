# Integration tests

Database-backed integration tests are currently colocated with the API binary because they exercise
its private repository boundary. `make integration-test` starts an isolated ephemeral PostgreSQL
service and runs the ignored suite. Tests assert migrations, repository transactions, delivery
claims, and group-event recovery without logging credentials, tokens, plaintext, or private key
material.
