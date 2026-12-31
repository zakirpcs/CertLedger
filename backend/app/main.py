import asyncio
import json
import datetime
import os
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse
from contextlib import asynccontextmanager

from sqlalchemy import inspect, text

from .database import Base, engine
from . import csrf, mailer, paging
from .routers import user, admin as admin_router
from .ca_ops import CERT_TYPES, CRL_URL


_INSECURE_SECRET_KEY = "change-this-in-production-please-use-a-long-random-string"
_INSECURE_ADMIN_PASSWORDS = {"admin123", "changeme", "password", "admin"}


def _verify_secure_config() -> None:
    """Fail closed if secrets are unset or left at insecure defaults."""
    problems = []
    secret_key = os.getenv("SECRET_KEY")
    if not secret_key or secret_key == _INSECURE_SECRET_KEY:
        problems.append("SECRET_KEY is unset or using the insecure default")
    elif len(secret_key) < 16:
        problems.append("SECRET_KEY is too short (use a long random string)")

    admin_password = os.getenv("ADMIN_PASSWORD")
    if not admin_password or admin_password.lower() in _INSECURE_ADMIN_PASSWORDS:
        problems.append("ADMIN_PASSWORD is unset or using an insecure default")

    if problems:
        raise RuntimeError(
            "Refusing to start due to insecure configuration: "
            + "; ".join(problems)
            + ". Set strong SECRET_KEY and ADMIN_PASSWORD values in your .env."
        )


def _migrate() -> None:
    """create_all() makes missing tables but never alters existing ones: add new columns here."""
    columns = {c["name"] for c in inspect(engine).get_columns("certificate_requests")}
    with engine.begin() as conn:
        if "cert_type" not in columns:
            conn.execute(text("ALTER TABLE certificate_requests "
                              "ADD COLUMN cert_type VARCHAR(20) NOT NULL DEFAULT 'both'"))
        if "user_id" not in columns:
            conn.execute(text("ALTER TABLE certificate_requests ADD COLUMN user_id INTEGER "
                              "REFERENCES users(id) ON DELETE SET NULL"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_certificate_requests_user_id "
                              "ON certificate_requests (user_id)"))
        if "expiry_reminders_sent" not in columns:
            conn.execute(text("ALTER TABLE certificate_requests ADD COLUMN expiry_reminders_sent TEXT"))


    users = {c["name"]: c for c in inspect(engine).get_columns("users")}
    with engine.begin() as conn:
        if "role" not in users:
            conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user'"))
        if "username" not in users:
            # Existing accounts get the part of their email before the @ as
            # their username (with the id added where two would clash).
            conn.execute(text("ALTER TABLE users ADD COLUMN username VARCHAR(64)"))
            conn.execute(text(r"""
                UPDATE users u SET username = CASE
                    WHEN base = '' OR base = 'admin'
                      OR (SELECT count(*) FROM users v
                          WHERE regexp_replace(lower(split_part(v.email, '@', 1)), '[^a-z0-9._-]', '', 'g') = base) > 1
                    THEN left(base, 50) || u.id ELSE left(base, 64) END
                FROM (SELECT id, regexp_replace(lower(split_part(email, '@', 1)), '[^a-z0-9._-]', '', 'g') AS base
                      FROM users) b
                WHERE b.id = u.id"""))
            conn.execute(text("UPDATE users SET username = 'user' || id WHERE username IS NULL OR username = ''"))
            conn.execute(text("ALTER TABLE users ALTER COLUMN username SET NOT NULL"))
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username)"))
        if not users["email"]["nullable"]:
            conn.execute(text("ALTER TABLE users ALTER COLUMN email DROP NOT NULL"))
        for name, ddl in (("totp_secret", "VARCHAR(64)"), ("totp_enabled_at", "TIMESTAMP"),
                          ("totp_last_step", "INTEGER"), ("recovery_codes", "TEXT")):
            if name not in users:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {name} {ddl}"))


def _ensure_admin() -> None:
    """First start (or upgrade from the shared admin password): create the
    administrator account "admin" with ADMIN_PASSWORD as its first password.

    Runs only while no administrator account exists, so ADMIN_PASSWORD is an
    initial password: once the account exists, changing .env changes nothing.
    """
    from .database import SessionLocal
    from .models import User
    from .auth import ADMIN_PASSWORD, hash_password
    with SessionLocal() as db:
        if db.query(User).filter(User.role == "admin").first():
            return
        username = "admin"
        if db.query(User).filter(User.username == username).first():
            username = "ca-admin"
        db.add(User(name="CA Administrator", username=username, role="admin",
                    password_hash=hash_password(ADMIN_PASSWORD), must_change_password=False))
        db.commit()
        print(f"Created administrator account '{username}' (first password: ADMIN_PASSWORD).", flush=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _verify_secure_config()
    Base.metadata.create_all(bind=engine)
    _migrate()
    _ensure_admin()
    reminders = asyncio.create_task(mailer.reminder_loop())
    yield
    reminders.cancel()


app = FastAPI(
    title="CertLedger",
    description="Internal Certificate Authority",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

app.middleware("http")(csrf.middleware)
app.add_exception_handler(csrf.CSRFError, csrf.error_response)


@app.middleware("http")
async def _default_user(request: Request, call_next):
    # Templates read request.state.user; portal pages set it once they know.
    request.state.user = None
    request.state.pending_count = 0
    return await call_next(request)


app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(user.router)
app.include_router(admin_router.router)


def _static_version() -> str:
    """Cache-busting token: newest mtime across the static dir.

    Changes on every rebuild/edit of a static asset, forcing browsers to
    fetch fresh JS/CSS instead of running a stale cached copy.
    """
    latest = 0.0
    for root, _dirs, files in os.walk("static"):
        for f in files:
            try:
                latest = max(latest, os.path.getmtime(os.path.join(root, f)))
            except OSError:
                pass
    return str(int(latest))


STATIC_VERSION = _static_version()


# Add custom Jinja2 filters to both template instances
def _configure_templates(tmpl: Jinja2Templates):
    tmpl.env.filters["from_json"] = json.loads

    tmpl.env.globals["now_dt"] = datetime.datetime.now(datetime.timezone.utc)
    tmpl.env.globals["static_v"] = STATIC_VERSION
    tmpl.env.globals["CERT_TYPES"] = CERT_TYPES
    tmpl.env.globals["CRL_URL"] = CRL_URL
    tmpl.env.globals["csrf_token"] = csrf.token
    tmpl.env.globals["page_links"] = paging.page_links


# Patch the template instances used by routers
from .routers.user import templates as user_tmpl
from .routers.admin import templates as admin_tmpl

_configure_templates(user_tmpl)
_configure_templates(admin_tmpl)
