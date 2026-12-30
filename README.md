# CertLedger

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Bootstrap](https://img.shields.io/badge/Bootstrap-5-7952B3?logo=bootstrap&logoColor=white)

An internal **Certificate Authority (CA)** web application for issuing and managing TLS/SSL certificates for your organization. Users submit Certificate Signing Requests (CSRs) through a self-service portal; an administrator reviews, signs, revokes, and manages them from an enterprise-styled admin panel.

Built with **FastAPI + PostgreSQL + Bootstrap 5**, deployed as a 4-service Docker Compose stack behind an nginx TLS reverse proxy.

---

## Features

- **One sign-in page for everyone** — users and administrators sign in at `/login` with their **username or email**; the account's role (User or Administrator) decides what they can do. Administrators are ordinary accounts in the **Users** list, so there can be several; the last active administrator can't be disabled, demoted or deleted, and nobody can disable or delete their own account.
- **Private, sign-in-only portal** — an administrator creates each account (no self sign-up). Users sign in to generate a CSR in-browser, submit it, and see **only their own** requests and certificates under **My Certificates**. Temporary passwords must be replaced at first sign-in; administrators can disable accounts, change roles or reset passwords at any time.
- **Two-factor sign-in** — any account can add a code from an authenticator app (TOTP: Microsoft/Google Authenticator, 1Password, Bitwarden…) under *Two-factor sign-in* in the account menu, with 8 one-time recovery codes. The Dashboard reminds administrators who haven't turned it on, and warns while the first `admin` account still uses the initial password from `.env`. Administrators can reset another person's two-factor sign-in; if nobody can sign in, `docker exec -it certledger-backend python -m app.console reset-2fa|reset-password <username>` resets an account from the server.
- **Activity log** — Authority → Activity log records who did what, when and from which IP: sign-ins and failed attempts, requests, signing, rejection, revocation and deletion, account and role changes, two-factor changes, and CA backups and restores. Each certificate's page shows its own history. The log can't be edited from the app and is included in CA backups.
- **One-click renewal** — *Renew* on an issued certificate (highlighted in the last 30 days) opens a new request with the same names, type, organisation details and validity; a new key is made in the browser. Administrators renew from the certificate's page, which opens Issue Certificate pre-filled. The activity log notes which serial each renewal replaces.
- **Email notifications** — Authority → Email notifications sets up the mail server (SMTP with STARTTLS or SSL/TLS, optional login; the password is stored encrypted) and what to send: new requests to administrators; *ready*, *rejected* (with the reason) and *revoked* notices to the requester; and expiry reminders to the owner at chosen days before expiry (30 and 7 by default; checked hourly; skipped once renewed). *Send test email* explains failures, and failed emails are recorded in the activity log.
- **CSV export** — *Export CSV* on All Certificates and on the Activity log downloads what the filters show (UTF-8, opens in Excel; cells that would run as spreadsheet formulas are neutralised).
- **Admin review workflow** — dashboard with live stats, pending-request queue, sign / reject / revoke actions, and a full certificate ledger.
- **Certificate lifecycle** — issue signed certificates, revoke with a reason, and publish a Certificate Revocation List (CRL).
- **mTLS ready** — every certificate has a type: **Server**, **Client** or **Server + Client**, with the matching key usages (`serverAuth` / `clientAuth`). Requesters pick the type, admins can change it at signing, and server types must name a DNS name or IP.
  - **Issue directly** — admins can create and sign a certificate in one step (key generated in their browser), with `.key`, `.crt`, full chain and `.p12` downloads.
  - **`.p12` bundles** — users turn their certificate and their own `.key` into a password-protected `.p12` on the status page, entirely in the browser.
  - **Public CRL** at `/crl.pem` and `/crl.der`, also served on the plain-HTTP port so certificates can point to it (`CRL_URL`).
  - **mTLS guide** (`/mtls`) — nginx, Apache, HAProxy, Kubernetes and Python server set-up; curl, browser, Python, Node.js and Java clients; CRL refresh and troubleshooting.
- **Encrypted CA backup** — Admin → CA Backup downloads one file with the CA key, certificate, serial counter and the whole ledger (certificates, revocations, user accounts), AES-256-encrypted with a passphrase that is never stored. It opens with plain `openssl` too. A new installation restores it from the CA setup page; restore is refused once a CA exists. The Dashboard warns until a backup is taken, and when certificates change after it.
- **Record deletion** with safety guards:
  - **Pending** and **rejected** requests can be deleted at any time (never issued, not on the CRL).
  - **Revoked** certificates can only be deleted **after they expire** — removing one earlier would silently drop it from the CRL and un-revoke it.
  - **Issued** certificates can never be deleted (must be revoked first).
- **Trust Store guide** — step-by-step CA installation instructions for browsers, Windows, macOS, Linux, and dev tools (Docker, Kubernetes, curl, Python, Node, Git, Java, OpenSSL).
- **Enterprise UI** — a cohesive "Refined Slate & Blue" theme across the whole site, button-less live search (type 3+ characters), and premium form controls.

---

## Screenshots

All screenshots use made-up sample data.

| Sign in | Admin dashboard |
|:---:|:---:|
| ![Sign in](docs/screenshots/login.png) | ![Dashboard](docs/screenshots/dashboard.png) |
| **All certificates** | **Activity log** |
| ![All certificates](docs/screenshots/certificates.png) | ![Activity log](docs/screenshots/activity.png) |
| **User portal** | **My certificates** |
| ![Home](docs/screenshots/home.png) | ![My certificates](docs/screenshots/my-certificates.png) |
| **Two-factor sign-in** | **CA information** |
| ![Two-factor sign-in](docs/screenshots/two-factor.png) | ![CA information](docs/screenshots/ca-info.png) |
| **Menus** | **Trust store guide** |
| ![Navigation](docs/screenshots/navigation.png) | ![Trust store](docs/screenshots/trust-store.png) |

On a phone, tables turn into cards:

<img src="docs/screenshots/phone.png" alt="My certificates on a phone" width="300">

---

## Architecture

The stack runs as four Docker services:

| Service | Image / Build | Role |
|---|---|---|
| `frontend` | `./frontend` (nginx) | TLS termination, HTTP→HTTPS redirect, reverse proxy to the backend. Exposes ports **80** and **443**. |
| `backend` | `./backend` (FastAPI/uvicorn) | Application server — templates, CA operations, and REST endpoints. |
| `database` | `postgres:16-alpine` | Persistent storage for certificate requests. |
| `certificate` | `./certificate` | One-shot init container that generates the nginx self-signed TLS cert on first run, then exits. |

**Tech stack:** FastAPI · SQLAlchemy · PostgreSQL 16 · `cryptography` for CA/CSR/CRL operations · Jinja2 templates · Bootstrap 5.

---

## Quick start

**Prerequisites:** Docker and Docker Compose.

```bash
# 1. Clone
git clone git@github.com:zakirpcs/CertLedger.git
cd CertLedger

# 2. Configure environment
cp .env.example .env
# then edit .env and set a strong ADMIN_PASSWORD and SECRET_KEY

# 3. Launch
docker compose up -d --build
```

Then open **https://localhost:1443** (the TLS cert is self-signed, so your browser will show a one-time warning). Plain HTTP is on port 88.

- **User portal:** https://localhost:1443/
- **Sign in:** https://localhost:1443/login: username `admin`, password `ADMIN_PASSWORD` (first start)

On first login the admin is guided through a one-time CA setup (common name, organization, country, validity).

---

## Configuration

Environment variables (see `.env.example`):

| Variable | Required | Description |
|---|---|---|
| `ADMIN_PASSWORD` | ✅ | First password of the `admin` account, created on first start. After that it changes nothing: change the password in the app (top-right menu → Change password). |
| `SECRET_KEY` | ✅ | Long random string used to sign admin session tokens. |
| `DB_PASSWORD` | optional | PostgreSQL password (defaults to `certledger`). |
| `CRL_URL` | optional | Revocation-list address written into issued certificates (CRL Distribution Point), e.g. `http://ca.example.com:88/crl.der`. Use the plain-HTTP port. Applies to certificates issued after it is set. |

> ⚠️ `.env` holds secrets and is git-ignored — never commit it. Only `.env.example` is tracked.

---

## Usage

### User flow
1. **Sign in** at `/login` with the account the admin created; choose your own password at first sign-in.
2. **Generate CSR** (`/generate`) — choose the certificate type (Server, Client or Server + Client) and create a key + CSR in the browser, or use your own OpenSSL command.
3. **Submit CSR** (`/submit`) — upload the CSR and choose the type; it is filed under your account.
4. **My Certificates** (`/status`) — your requests and certificates, filterable by status.
5. **Download** the signed certificate (or the full chain) once approved, build a **`.p12`** from it and your key if you need one, and install the **CA root** from the **Trust Store** (`/trust`).
6. **Set up mTLS** with the **mTLS Guide** (`/mtls`).

### Admin flow
1. **Sign in** at `/login` as `admin` (or any account with the Administrator role).
2. **Dashboard** — pending/issued/revoked/rejected counts, certificates expiring within 30 days, and recent activity.
3. **Pending Requests** — review and **sign** or **reject** incoming CSRs; the certificate type can be changed before signing.
4. **All Certificates** — filter by status, search, view details, **revoke** issued certs, and **delete** eligible records.
5. **Issue Certificate** — create a server or client certificate and sign it at once, for people and services that don't request their own; optionally link it to a user's account.
6. **Users** — create portal accounts (with a generated or chosen temporary password), disable/enable them, reset passwords, delete them. Deleting an account keeps its certificates in the ledger.
7. **CA Backup** — download an encrypted backup; keep the file and its passphrase off the server, in separate places.
8. **Activity log** — see who signed, rejected or revoked what, account changes, and sign-ins, with search and filters.
9. **CA Information** — view CA details, download the CA certificate (`/ca.crt`) and the CRL (`/crl.pem`, `/crl.der`).

---

## Project structure

```
.
├── docker-compose.yml          # 4-service stack definition
├── .env.example                # config template (copy to .env)
├── frontend/                   # nginx reverse proxy + TLS
├── certificate/                # one-shot self-signed cert generator
├── database/                   # Postgres init SQL
├── tests/                      # end-to-end test suites and runner (tests/run.sh)
└── backend/
    ├── app/
    │   ├── main.py             # FastAPI app + template config
    │   ├── models.py           # CertificateRequest model, CertStatus enum
    │   ├── ca_ops.py           # CA init, CSR signing per type (server/client), CRL generation
    │   ├── auth.py             # session tokens, password hashing
    │   ├── portal.py           # sign-in for all accounts: current user, role checks, throttling
    │   ├── mfa.py              # two-factor sign-in (TOTP) and recovery codes
    │   ├── audit.py            # the activity log
    │   ├── csrf.py             # CSRF cookie, tokens and checks
    │   ├── renewal.py          # pre-filling a renewal from an issued certificate
    │   ├── mailer.py           # SMTP settings, notices and hourly expiry reminders
    │   ├── backup.py           # encrypted CA backup and restore
    │   ├── console.py          # server-console account recovery
    │   └── routers/            # user (public) + admin routes
    ├── templates/              # Jinja2 templates (public + admin/)
    └── static/                 # CSS, JS (certlib.js: in-browser keys, CSRs, .p12), vendored Bootstrap + forge
```

---

## Development notes

The backend image **bakes in** `templates/` and `static/` (no bind mounts). Editing a template or asset requires a rebuild — a plain `docker restart` will **not** pick up changes:

```bash
docker compose build backend && docker compose up -d backend
```

Static assets are cache-busted automatically via a `static_v` token (computed from the newest file mtime in `static/`), so browsers always fetch fresh CSS/JS after a rebuild.

---

## Tests

`tests/run.sh` builds CertLedger and runs seven end-to-end suites (about 300 checks) against a throwaway stack on `127.0.0.1:18088/18443`, in a headless browser and over HTTPS: sign-in and roles, backup and restore, the Users page, every page at phone/tablet/desktop widths, the activity log and two-factor sign-in, CSRF/renewal/CSV export, and email notifications (against a local SMTP server on the test network). Upgrades from older versions are tested too. See [tests/README.md](tests/README.md).

---

## Security notes

Reviewed against the **OWASP Top 10**. Protections in place:

- **HTTPS everywhere** — HTTP is 301-redirected to HTTPS; **HSTS** enforces it. The only exceptions are the public, signed `/ca.crt`, `/crl.pem` and `/crl.der` (GET only), which revocation checkers must be able to fetch without TLS. Self-signed by default — front it with a real certificate in production.
- **Hardened headers** — a restrictive **Content-Security-Policy** (`default-src 'self'`, no external origins, `object-src 'none'`, `frame-ancestors 'self'`), plus `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **CSRF tokens** — every POST must carry a token derived (HMAC with `SECRET_KEY`) from a random per-browser cookie; forms get it from the page, `fetch` calls send it as `X-CSRF-Token`. A forged form on another site is refused with 403.
- **Session cookies** are `HttpOnly`, `Secure`, and `SameSite=Lax`. Sessions are signed with `SECRET_KEY` and expire after 8 hours.
- **Two-factor sign-in (TOTP, RFC 6238)** — the session starts only after the code; between the two steps a signed 5-minute cookie (scoped to `/login`) proves the password was right. Each code is accepted once, wrong codes are throttled (5 per account per 5 minutes), and recovery codes are stored as SHA-256 hashes. Turning it on signs out the account's other sessions.
- **Login brute-force throttling** — 5 failed attempts per account and 20 per IP within 5 minutes (so one office NAT doesn't lock everyone out). The client IP is taken from nginx's `X-Real-IP`, which clients can't forge. Passwords are compared in constant time.
- **Accounts** — passwords are hashed with **scrypt**; unknown usernames take as long as wrong passwords and get the same answer. Admin rights come from the account's role, read from the database on every request, so promoting, demoting or disabling someone takes effect at once. Sessions are bound to the account's password: changing or resetting a password, or disabling an account, signs out its other sessions.
- **Per-user data** — users can open and download only their own requests; ownership is checked on every page and download. Only `/ca.crt`, `/crl.pem` and `/crl.der` are public.
- **Fail-closed configuration** — the app refuses to start if `SECRET_KEY` or `ADMIN_PASSWORD` is unset or left at an insecure default.
- **Injection-safe** — all database access is via the SQLAlchemy ORM (parameterized); templates use Jinja2 auto-escaping; download filenames are sanitized to prevent `Content-Disposition` header injection; uploaded CSRs are size-capped and signature-verified.
- The CA private key and issued-certificate data live in the `ca-data` Docker volume — back it up and protect it accordingly.
- **Private keys never reach the server** — keys made on the generator and Issue pages, and `.p12` bundles, are produced in the browser. The direct-issue API also refuses cross-origin requests.
- Deleting a revoked certificate removes its serial from the CRL, which is why deletion is blocked until the certificate has expired.

> Note: issued certificates carry the SANs requested in the CSR — always review request details before signing.

---

## License

Released under the [MIT License](LICENSE).
