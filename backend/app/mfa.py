"""Two-factor sign-in: time-based one-time codes (TOTP, RFC 6238) and recovery codes.

Works with any authenticator app (Google/Microsoft Authenticator, 1Password,
Authy...): SHA-1, 6 digits, 30-second steps. A code is accepted for the
current step or one step either side (clock drift), and only once.
"""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote

import segno

DIGITS, PERIOD, WINDOW = 6, 30, 1
RECOVERY_COUNT = 8


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def verify(secret: str, code: str, last_step: int | None) -> int | None:
    """The step the code belongs to if valid and not used before, else None."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    now = int(time.time()) // PERIOD
    for step in range(now - WINDOW, now + WINDOW + 1):
        if hmac.compare_digest(_code(secret, step), code):
            return step if last_step is None or step > last_step else None
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "CertLedger") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}")


def qr_svg(uri: str) -> str:
    """Inline SVG (no external request, allowed by the CSP)."""
    return segno.make(uri, error="m").svg_inline(scale=5, border=2, dark="#0f172a", light="#ffffff")


def format_secret(secret: str) -> str:
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


# --- Recovery codes: one-time, stored as SHA-256 (they are long random values) ---

def _hash(code: str) -> str:
    return hashlib.sha256(code.replace("-", "").strip().lower().encode()).hexdigest()


def new_recovery_codes() -> tuple[list[str], str]:
    """(codes to show once, JSON of their hashes to store)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = ["-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(2)) for _ in range(RECOVERY_COUNT)]
    return codes, json.dumps([_hash(c) for c in codes])


def use_recovery_code(stored: str | None, code: str) -> str | None:
    """New JSON with the code removed if it was valid and unused, else None."""
    try:
        hashes = json.loads(stored or "[]")
    except ValueError:
        return None
    h = _hash(code)
    for candidate in hashes:
        if hmac.compare_digest(candidate, h):
            hashes.remove(candidate)
            return json.dumps(hashes)
    return None


def recovery_left(stored: str | None) -> int:
    try:
        return len(json.loads(stored or "[]"))
    except ValueError:
        return 0
