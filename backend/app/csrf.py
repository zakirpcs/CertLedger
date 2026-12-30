"""CSRF protection: a random per-browser cookie, and a token derived from it
that every POST must send back (form field csrf_token or header X-CSRF-Token).

Another site can make a browser send the cookie, but can't read the page to
learn the token, and can't compute it without SECRET_KEY. SameSite=Lax
cookies already stop most cross-site posts; this is the second layer.
"""
import hashlib
import hmac
import secrets

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse

from .auth import SECRET_KEY

COOKIE = "cl_csrf"
FIELD = "csrf_token"
HEADER = "x-csrf-token"
COOKIE_MAX_AGE = 30 * 24 * 3600
_SAFE = {"GET", "HEAD", "OPTIONS"}
_FORM_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")


class CSRFError(Exception):
    pass


def _seed(request: Request) -> str:
    return request.cookies.get(COOKIE) or getattr(request.state, "csrf_seed", "")


def token(request: Request) -> str:
    """The token for this browser (for templates: {{ csrf_token(request) }})."""
    seed = _seed(request)
    return hmac.new(SECRET_KEY.encode(), b"csrf:" + seed.encode(), hashlib.sha256).hexdigest() if seed else ""


async def middleware(request: Request, call_next):
    """Give every browser the cookie on its first visit."""
    new_seed = None
    if not request.cookies.get(COOKIE):
        new_seed = request.state.csrf_seed = secrets.token_urlsafe(32)
    response = await call_next(request)
    if new_seed:
        response.set_cookie(COOKIE, new_seed, httponly=True, secure=True, samesite="lax", max_age=COOKIE_MAX_AGE)
    return response


async def verify(request: Request) -> None:
    """Router dependency: refuse unsafe requests without the right token."""
    if request.method in _SAFE:
        return
    sent = request.headers.get(HEADER, "")
    if not sent and request.headers.get("content-type", "").startswith(_FORM_TYPES):
        sent = str((await request.form()).get(FIELD) or "")      # parsed once; the route reuses it
    expected = token(request) if request.cookies.get(COOKIE) else ""
    if not expected or not hmac.compare_digest(sent, expected):
        raise CSRFError()


def error_response(request: Request, _exc: CSRFError):
    message = "This form has expired or didn't come from CertLedger. Go back, reload the page and try again."
    if "application/json" in request.headers.get("accept", "") or request.headers.get("content-type", "").startswith("application/json"):
        return JSONResponse({"error": message}, status_code=403)
    return HTMLResponse(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Form expired · CertLedger</title><link rel='stylesheet' href='/static/vendor/bootstrap.min.css'></head>"
        "<body class='bg-light'><main class='container py-5' style='max-width:560px'><h1 class='h4 fw-bold'>Please try again</h1>"
        f"<p class='text-muted'>{message}</p><a class='btn btn-primary' href='javascript:history.back()'>Go back</a> "
        "<a class='btn btn-link' href='/'>Home</a></main></body></html>", status_code=403)
