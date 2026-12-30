# CertLedger integration tests

End-to-end checks against a real, throwaway CertLedger: nginx, the backend and
PostgreSQL in Docker, driven over HTTPS with `requests` and a headless Chromium
(Playwright).

```bash
pip install requests playwright && playwright install chromium
tests/run.sh                  # all suites, about 15 minutes
tests/run.sh sign_in backup   # just some
KEEP=1 tests/run.sh layout    # keep the stack and screenshots afterwards
```

Needs Docker with Compose v2, `openssl` and `git`. The stack listens on
`127.0.0.1:18088` (HTTP) and `127.0.0.1:18443` (HTTPS) and uses the Docker
subnet `172.31.250.0/24` (set `CL_TEST_SUBNET` to change it). Each suite starts
from an empty database; nothing touches a running CertLedger.

| Suite | Covers |
|---|---|
| `sign_in` | one sign-in for users and admins, roles, guards, upgrade from an older version (`921fe23`) |
| `backup` | encrypted CA backup, opening it with `openssl`, restore on a new installation |
| `users_page` | the Users list and form in a browser |
| `layout` | every page at 375, 768 and 1280 px: no sideways scrolling, no script errors |
| `audit_two_factor` | activity log, two-factor sign-in, recovery codes, console recovery, upgrade from `da8f3b6` |
| `csrf_renewal_csv` | CSRF tokens (including a forged cross-site form), one-click renewal, CSV export |
| `email` | SMTP settings and validation, encrypted password, test email and its error messages, notices for new/signed/rejected/revoked requests, expiry reminders, header injection; uses `helpers/smtp_sink.py`, a small SMTP server (STARTTLS, login) on the test network |

`helpers/sitecustomize.py` (loaded through `PYTHONPATH`) makes `requests`
sessions send the CSRF token the way CertLedger's pages do.
