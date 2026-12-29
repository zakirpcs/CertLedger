# TLS certificate

nginx serves HTTPS with `certledger.crt` and `certledger.key` from this folder
(another folder can be set with `CERTS_DIR` in `.env`).

- **Neither file here:** on start-up the `certificate` container writes a
  self-signed pair (browsers warn).
- **Your own certificate:** put the certificate (PEM; intermediate CA
  certificates after it) and its unencrypted key here under those names,
  `chmod 600 certledger.key`, then `docker compose up -d --no-deps frontend`.
  Existing files are never overwritten.

Recommended: issue it from CertLedger itself (Admin → Issue Certificate, type
Server, SANs = every name and IP users open the site with) and install the
CA certificate (`/ca.crt`) on users' machines: the site is then trusted with no
warnings, and appears in the ledger with its expiry date.

Keep the `.key` private: never copy it elsewhere or commit it.
