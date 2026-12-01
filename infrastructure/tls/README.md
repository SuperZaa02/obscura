# TLS certificates

The production Docker Compose proxy requires `fullchain.pem` and `privkey.pem` in this directory.
Provide a valid certificate/key pair for the public hostname before starting the proxy. This folder
is intentionally not populated with a development/self-signed private key.

Keep the private key secret, restrict file permissions on the host, and renew/rotate it using your
chosen certificate management process. Do not commit certificate private keys.
