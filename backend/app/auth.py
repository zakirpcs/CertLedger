import os
import hashlib
import hmac
import secrets
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from fastapi import Request, HTTPException, Cookie
from typing import Optional

SECRET_KEY = os.getenv("SECRET_KEY", "change-this-in-production-please-use-a-long-random-string")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
SESSION_MAX_AGE = 3600 * 8  # 8 hours

_serializer = URLSafeTimedSerializer(SECRET_KEY)
# Portal-user tokens are signed in a separate context (salt), so a user's token
# can never be accepted as an admin token, nor the reverse.
_user_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="certledger-user-session")
USER_COOKIE = "cl_user"


def create_session_token() -> str:
    return _serializer.dumps({"role": "admin"})


def verify_session_token(token: str) -> bool:
    try:
        data = _serializer.loads(token, max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return False
    return isinstance(data, dict) and data.get("role") == "admin"


def create_user_token(user_id: int, epoch: int) -> str:
    return _user_serializer.dumps({"uid": user_id, "ep": epoch})


def load_user_token(token: str):
    """(user_id, epoch) from a valid, unexpired user token, else None."""
    try:
        data = _user_serializer.loads(token, max_age=SESSION_MAX_AGE)
        return int(data["uid"]), int(data["ep"])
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


def password_problem(password: str, email: str = "") -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > 256:
        return "That password is too long."
    if email and password.strip().lower() == email.strip().lower():
        return "The password can't be the email address."
    return None


def generate_password() -> str:
    """A temporary password the admin hands to the user: 4 groups, easy to read out."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def check_password(password: str) -> bool:
    expected = ADMIN_PASSWORD.encode()
    provided = password.encode()
    return hmac.compare_digest(
        hashlib.sha256(expected).digest(),
        hashlib.sha256(provided).digest(),
    )


def require_admin(request: Request):
    token = request.cookies.get("session")
    if not token or not verify_session_token(token):
        raise HTTPException(status_code=302, headers={"Location": "/admin/login"})
    return True
