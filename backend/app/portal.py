"""Sign-in for everyone: who is signed in, and page protection.

Users and administrators sign in on the same page (/login). Portal pages need
any signed-in account; admin pages need one with the admin role. The CA
certificate and the CRL stay public (see routers/user.py), because servers
must fetch them unattended.
"""
import time
from urllib.parse import quote

from fastapi import Request, HTTPException, Depends
from sqlalchemy.orm import Session

from .auth import USER_COOKIE, load_user_token, token_matches
from .database import get_db
from .models import User, CertificateRequest, CertStatus
from sqlalchemy import func

PASSWORD_PAGE = "/account/password"


def current_user(request: Request, db: Session) -> User | None:
    """The signed-in, active user, or None. Also stored on request.state for templates."""
    user = None
    token = request.cookies.get(USER_COOKIE)
    loaded = load_user_token(token) if token else None
    if loaded:
        candidate = db.get(User, loaded[0])
        if candidate and candidate.is_active and token_matches(loaded, candidate):
            user = candidate
    request.state.user = user
    return user


def login_redirect(request: Request) -> HTTPException:
    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return HTTPException(status_code=302, headers={"Location": f"/login?next={quote(target, safe='')}"})


def require_user(request: Request, db: Session, allow_password_change_pending: bool = False) -> User:
    user = current_user(request, db)
    if not user:
        raise login_redirect(request)
    if user.must_change_password and not allow_password_change_pending:
        raise HTTPException(status_code=302, headers={"Location": PASSWORD_PAGE})
    return user


def require_admin(request: Request, db: Session = Depends(get_db)) -> User:
    """Dependency for admin pages: a signed-in account with the admin role."""
    user = require_user(request, db)
    if not user.is_admin:
        raise HTTPException(status_code=302, headers={"Location": "/"})
    set_admin_menu(request, db)
    return user


def set_admin_menu(request: Request, db: Session) -> None:
    """Pages shared by both areas (guides, change password) show the admin
    layout to administrators: give its menu the pending-request badge."""
    user = request.state.user
    if user and user.is_admin:
        request.state.pending_count = db.query(func.count(CertificateRequest.id)).filter(
            CertificateRequest.status == CertStatus.PENDING).scalar()


def home_for(user: User) -> str:
    return "/admin/dashboard" if user.is_admin else "/"


def safe_next(target: str | None) -> str:
    """Only same-site paths: never redirect a signed-in user to another site."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"


# --- Sign-in throttling (in-memory; single uvicorn worker) ---
_WINDOW = 300          # seconds
_MAX_FAILS_USER = 5    # per account: protects each password
_MAX_FAILS_IP = 20     # per client IP: stops guessing across many accounts, while
                       # colleagues behind one office NAT don't lock each other out
_fails: dict[str, list[float]] = {}


def _recent(key: str) -> list[float]:
    now = time.time()
    recent = [t for t in _fails.get(key, []) if now - t < _WINDOW]
    if recent:
        _fails[key] = recent
    else:
        _fails.pop(key, None)
    return recent


def login_blocked(ip: str, email: str) -> bool:
    return len(_recent("ip:" + ip)) >= _MAX_FAILS_IP or len(_recent("user:" + email)) >= _MAX_FAILS_USER


def record_failure(ip: str, email: str) -> None:
    for key in ("ip:" + ip, "user:" + email):
        _fails.setdefault(key, []).append(time.time())


def clear_failures(ip: str, email: str) -> None:
    # Only the account's own count: clearing the IP count too would let anyone
    # with a working account reset it between guesses at other accounts.
    _fails.pop("user:" + email, None)
