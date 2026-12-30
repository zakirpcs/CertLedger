import os
import re
import hashlib
import hmac
import secrets
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from fastapi import Request, HTTPException, Cookie
from typing import Optional

SECRET_KEY = os.getenv("SECRET_KEY", "change-this-in-production-please-use-a-long-random-string")
# Only the first administrator account's initial password (see main._ensure_admin).
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
SESSION_MAX_AGE = 3600 * 8  # 8 hours

# One session for everyone. What a session may do comes from the account's
# role, read from the database on every request, so promoting, demoting or
# disabling someone takes effect at once.
_user_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="certledger-user-session")
USER_COOKIE = "cl_user"
LEGACY_ADMIN_COOKIE = "session"   # the old shared-password admin session; cleared on sign-in/out


def _hash_tag(password_hash: str) -> str:
    # Binds a session to the account's current password hash: a session can't
    # carry over to a different account that later gets the same id (e.g.
    # after a restore), and changing the password ends other sessions.
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def create_user_token(user_id: int, epoch: int, password_hash: str) -> str:
    return _user_serializer.dumps({"uid": user_id, "ep": epoch, "h": _hash_tag(password_hash)})


def load_user_token(token: str):
    """(user_id, epoch, hash_tag) from a valid, unexpired session token, else None."""
    try:
        data = _user_serializer.loads(token, max_age=SESSION_MAX_AGE)
        return int(data["uid"]), int(data["ep"]), str(data["h"])
    except (BadSignature, SignatureExpired, KeyError, TypeError, ValueError):
        return None


def token_matches(loaded, user) -> bool:
    _uid, epoch, tag = loaded
    return user.session_epoch == epoch and hmac.compare_digest(tag, _hash_tag(user.password_hash))


# Between the password and the two-factor code: proves the password was right
# for this account, for a few minutes. Not a session: it opens nothing else.
_mfa_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="certledger-mfa-pending")
MFA_COOKIE = "cl_mfa"
MFA_MAX_AGE = 300


def create_mfa_token(user, next_url: str) -> str:
    return _mfa_serializer.dumps({"uid": user.id, "ep": user.session_epoch, "h": _hash_tag(user.password_hash), "next": next_url})


def load_mfa_token(token: str | None):
    """(user_id, epoch, hash_tag, next) if valid and unexpired, else None."""
    if not token:
        return None
    try:
        data = _mfa_serializer.loads(token, max_age=MFA_MAX_AGE)
        return int(data["uid"]), int(data["ep"]), str(data["h"]), str(data.get("next") or "")
    except (BadSignature, SignatureExpired, KeyError, TypeError, ValueError):
        return None


# --- Portal user passwords: scrypt (memory-hard, Python standard library) ---
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1
MIN_PASSWORD_LENGTH = 10


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(digest) // 2)
        return hmac.compare_digest(got.hex(), digest)
    except (ValueError, TypeError):
        return False


# Checked against when the email is unknown, so a wrong email takes as long as
# a wrong password and response times don't reveal which accounts exist.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


def password_problem(password: str, *names: str | None) -> str | None:
    """None if acceptable; names are the account's username and email."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > 256:
        return "That password is too long."
    if any(n and password.strip().lower() == n.strip().lower() for n in names):
        return "The password can't be the username or email address."
    return None


USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,31}")


def username_problem(username: str) -> str | None:
    if not USERNAME_RE.fullmatch(username):
        return "Use 2–32 characters: lower-case letters, digits, dot, dash or underscore, starting with a letter or digit."
    return None


def generate_password() -> str:
    """A temporary password the admin hands to the user: 4 groups, easy to read out."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


