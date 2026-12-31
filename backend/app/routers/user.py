import os
import re
import uuid
import json
import datetime
from fastapi import APIRouter, Request, Form, UploadFile, File, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import CertificateRequest, CertStatus, User
from ..ca_ops import parse_csr, ca_exists, get_ca_info, check_cert_type, generate_crl, certificate_file, CA_CERT_PATH, DEFAULT_CERT_TYPE
from ..ca_ops import CRL_URL as CRL_URL_PUBLIC
from ..auth import (USER_COOKIE, LEGACY_ADMIN_COOKIE, SESSION_MAX_AGE, create_user_token, verify_password,
                    hash_password, password_problem, DUMMY_PASSWORD_HASH, MFA_COOKIE, MFA_MAX_AGE,
                    create_mfa_token, load_mfa_token, token_matches)
from .. import audit, csrf, mailer, mfa, paging, renewal
from ..portal import (current_user, require_user, safe_next, login_redirect, home_for, set_admin_menu,
                      login_blocked, record_failure, clear_failures)
from ..audit import client_ip as _client_ip

router = APIRouter(dependencies=[Depends(csrf.verify)])
templates = Jinja2Templates(directory="templates")


def _set_user_cookie(response, user: User) -> None:
    response.set_cookie(USER_COOKIE, create_user_token(user.id, user.session_epoch, user.password_hash),
                        httponly=True, secure=True, samesite="lax", max_age=SESSION_MAX_AGE)


# --- Sign in / out / password ---

def _login_page(request: Request, login: str = "", next: str = "", error: str | None = None,
                notice: str | None = None, status_code: int = 200, step: str = "password", account: User | None = None):
    return templates.TemplateResponse("login.html", {
        "request": request, "login": login, "next": next, "error": error, "notice": notice, "ca_ready": ca_exists(),
        "step": step, "account": account,
    }, status_code=status_code)


_NOTICES = {
    "signed-out": "You have been signed out.",
    "restored": "The backup was restored. Sign in with an account from the backup.",
    "2fa-expired": "That took too long. Sign in again.",
}


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "", notice: str = "", db: Session = Depends(get_db)):
    user = current_user(request, db)
    if user:
        return RedirectResponse(safe_next(next) if next else home_for(user), status_code=302)
    return _login_page(request, next=safe_next(next) if next else "", notice=_NOTICES.get(notice))


@router.post("/login", response_class=HTMLResponse)
async def login(request: Request, login: str = Form(""), password: str = Form(""), next: str = Form(""),
                db: Session = Depends(get_db)):
    """One sign-in for everyone: username or email, then the account's role decides where it lands."""
    login = login.strip().lower()[:255]
    next = safe_next(next) if next else ""
    ip = _client_ip(request)
    if not login or not password:
        return _login_page(request, login, next, "Enter your username or email and your password.", status_code=400)
    if login_blocked(ip, login):
        return _login_page(request, login, next, "Too many failed attempts. Wait a few minutes and try again.", status_code=429)

    column = User.email if "@" in login else User.username
    user = db.query(User).filter(column == login).first()
    ok = verify_password(password, user.password_hash if user else DUMMY_PASSWORD_HASH) and user is not None
    if not ok:
        record_failure(ip, login)
        # The name typed is not stored for unknown accounts: people sometimes
        # type their password into the username field.
        audit.record(db, "auth.sign_in_failed", "Wrong password" if user else "Sign-in failed: no such account",
                     request=request, actor=user, actor_name=None if user else "unknown",
                     target=user.username if user else None)
        return _login_page(request, login, next, "Wrong username, email or password.", status_code=401)
    if not user.is_active:
        audit.record(db, "auth.sign_in_failed", "Account is disabled", request=request, actor=user, target=user.username)
        return _login_page(request, login, next, "This account is disabled. Contact your CA administrator.", status_code=403)

    clear_failures(ip, login)
    if user.has_2fa:
        # Password is right; the session starts only after the code.
        response = RedirectResponse("/login/verify", status_code=302)
        response.set_cookie(MFA_COOKIE, create_mfa_token(user, next), httponly=True, secure=True,
                            samesite="lax", max_age=MFA_MAX_AGE, path="/login")
        return response
    return _finish_sign_in(request, db, user, next, "Signed in")


HINT_COOKIE = "cl_hint"


def _finish_sign_in(request: Request, db: Session, user: User, next: str, summary: str) -> RedirectResponse:
    user.last_login_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    audit.record(db, "auth.sign_in", summary, request=request, actor=user, target=user.username)
    if user.must_change_password:
        target = "/account/password"
    elif next and (user.is_admin or not next.startswith("/admin")):
        target = next
    else:
        target = home_for(user)
    response = RedirectResponse(target, status_code=302)
    _set_user_cookie(response, user)
    if user.is_admin and not user.has_2fa and not user.must_change_password:
        # A one-time nudge: the next page shows a toast suggesting two-factor sign-in (main.js reads and clears it).
        response.set_cookie(HINT_COOKIE, "2fa", max_age=120, secure=True, samesite="lax", path="/")
    response.delete_cookie(LEGACY_ADMIN_COOKIE, httponly=True, secure=True, samesite="lax")
    response.delete_cookie(MFA_COOKIE, httponly=True, secure=True, samesite="lax", path="/login")
    return response


def _pending_2fa(request: Request, db: Session):
    """(user, next) for a password-checked sign-in waiting for its code, else None."""
    loaded = load_mfa_token(request.cookies.get(MFA_COOKIE))
    if not loaded:
        return None
    uid, epoch, tag, next = loaded
    user = db.get(User, uid)
    if not user or not user.is_active or not user.has_2fa or not token_matches((uid, epoch, tag), user):
        return None
    return user, safe_next(next) if next else ""


@router.get("/login/verify", response_class=HTMLResponse)
async def verify_page(request: Request, db: Session = Depends(get_db)):
    pending = _pending_2fa(request, db)
    if not pending:
        return RedirectResponse("/login?notice=2fa-expired", status_code=302)
    return _login_page(request, step="2fa", account=pending[0])


@router.post("/login/verify", response_class=HTMLResponse)
async def verify_code(request: Request, code: str = Form(""), db: Session = Depends(get_db)):
    pending = _pending_2fa(request, db)
    if not pending:
        return RedirectResponse("/login?notice=2fa-expired", status_code=302)
    user, next = pending
    ip, key = _client_ip(request), f"2fa:{user.id}"

    def fail(msg, status_code=401):
        return _login_page(request, error=msg, step="2fa", account=user, status_code=status_code)
    if login_blocked(ip, key):
        return fail("Too many wrong codes. Wait a few minutes and try again.", 429)
    code = code.strip()
    if not code:
        return fail("Enter the code from your authenticator app.", 400)

    digits = code.replace(" ", "")
    if digits.isdigit():
        step = mfa.verify(user.totp_secret, digits, user.totp_last_step)
        if step is not None:
            user.totp_last_step = step
            clear_failures(ip, key)
            return _finish_sign_in(request, db, user, next, "Signed in with two-factor")
    else:
        remaining = mfa.use_recovery_code(user.recovery_codes, code)
        if remaining is not None:
            user.recovery_codes = remaining
            clear_failures(ip, key)
            db.commit()
            left = mfa.recovery_left(remaining)
            audit.record(db, "mfa.recovery_used", f"Signed in with a recovery code ({left} left)",
                         request=request, actor=user, target=user.username)
            return _finish_sign_in(request, db, user, next, "Signed in with a recovery code")
    record_failure(ip, key)
    audit.record(db, "auth.2fa_failed", "Wrong or reused two-factor code", request=request, actor=user, target=user.username)
    return fail("That code isn't right, or it was already used. Wait for the next one and try again.")


def signed_out(notice: str = "signed-out") -> RedirectResponse:
    response = RedirectResponse(f"/login?notice={notice}", status_code=302)
    for cookie in (USER_COOKIE, LEGACY_ADMIN_COOKIE):
        response.delete_cookie(cookie, httponly=True, secure=True, samesite="lax")
    return response


@router.get("/logout")
async def logout(request: Request, db: Session = Depends(get_db)):
    user = current_user(request, db)
    if user:
        audit.record(db, "auth.sign_out", "Signed out", request=request, actor=user, target=user.username)
    return signed_out()


@router.get("/account/password", response_class=HTMLResponse)
async def password_page(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db, allow_password_change_pending=True)
    set_admin_menu(request, db)
    return templates.TemplateResponse("account_password.html", {"request": request, "user": user, "error": None, "done": False})


@router.post("/account/password", response_class=HTMLResponse)
async def change_password(request: Request, current_password: str = Form(...), new_password: str = Form(...),
                          confirm_password: str = Form(...), db: Session = Depends(get_db)):
    user = require_user(request, db, allow_password_change_pending=True)
    set_admin_menu(request, db)
    ip = _client_ip(request)
    as_json = "application/json" in request.headers.get("accept", "")      # the Change password dialog

    def fail(msg, code=400):
        if as_json:
            return JSONResponse({"error": msg}, status_code=code)
        return templates.TemplateResponse("account_password.html", {"request": request, "user": user, "error": msg, "done": False},
                                          status_code=code)
    if login_blocked(ip, user.username):
        return fail("Too many failed attempts. Wait a few minutes and try again.", 429)
    if not verify_password(current_password, user.password_hash):
        record_failure(ip, user.username)
        audit.record(db, "auth.sign_in_failed", "Wrong current password on Change password", request=request,
                     target=user.username)
        return fail("Your current password is not correct.", 401)
    if new_password != confirm_password:
        return fail("The new passwords don't match.")
    if new_password == current_password:
        return fail("Choose a password different from the current one.")
    problem = password_problem(new_password, user.username, user.email)
    if problem:
        return fail(problem)

    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    user.session_epoch += 1          # signs out every other session of this user
    db.commit()
    audit.record(db, "auth.password_changed", "Changed their password", request=request, target=user.username)
    if as_json:
        response = JSONResponse({"ok": True})
    else:
        response = templates.TemplateResponse("account_password.html", {"request": request, "user": user, "error": None, "done": True})
    _set_user_cookie(response, user)  # ...but keeps this one
    return response


# --- Two-factor sign-in (any account; recommended for administrators) ---

def _2fa_page(request: Request, user: User, *, error: str | None = None, codes: list[str] | None = None,
              status_code: int = 200):
    if user.has_2fa:
        state = "codes" if codes else "on"
    elif user.totp_secret:
        state = "setup"
    else:
        state = "off"
    ctx = {"request": request, "user": user, "state": state, "error": error, "codes": codes,
           "recovery_left": mfa.recovery_left(user.recovery_codes)}
    if state == "setup":
        ctx["qr_svg"] = mfa.qr_svg(mfa.provisioning_uri(user.totp_secret, user.username))
        ctx["secret"] = mfa.format_secret(user.totp_secret)
    if request.headers.get("x-cl-fragment") == "1":          # the account menu's dialog
        ctx["in_dialog"] = True
        return templates.TemplateResponse("partials/twofa_card.html", ctx, status_code=status_code)
    return templates.TemplateResponse("account_2fa.html", ctx, status_code=status_code)


def _check_code(request: Request, db: Session, user: User, code: str) -> str | None:
    """None if the authenticator code is right (and marks it used), else the error to show."""
    ip, key = _client_ip(request), f"2fa:{user.id}"
    if login_blocked(ip, key):
        return "Too many wrong codes. Wait a few minutes and try again."
    step = mfa.verify(user.totp_secret, code, user.totp_last_step)
    if step is None:
        record_failure(ip, key)
        return "That code isn't right, or it was already used. Wait for the next one and try again."
    clear_failures(ip, key)
    user.totp_last_step = step
    return None


@router.get("/account/2fa", response_class=HTMLResponse)
async def two_factor_page(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    set_admin_menu(request, db)
    return _2fa_page(request, user)


@router.post("/account/2fa/start", response_class=HTMLResponse)
async def two_factor_start(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    if not user.has_2fa:
        user.totp_secret, user.totp_last_step, user.recovery_codes = mfa.new_secret(), None, None
        db.commit()
    return RedirectResponse("/account/2fa", status_code=302)


@router.post("/account/2fa/cancel", response_class=HTMLResponse)
async def two_factor_cancel(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    if not user.has_2fa:
        user.totp_secret = None
        db.commit()
    return RedirectResponse("/account/2fa", status_code=302)


@router.post("/account/2fa/enable", response_class=HTMLResponse)
async def two_factor_enable(request: Request, code: str = Form(""), db: Session = Depends(get_db)):
    user = require_user(request, db)
    set_admin_menu(request, db)
    if user.has_2fa or not user.totp_secret:
        return RedirectResponse("/account/2fa", status_code=302)
    error = _check_code(request, db, user, code)
    if error:
        db.commit()
        return _2fa_page(request, user, error=error, status_code=400)
    codes, stored = mfa.new_recovery_codes()
    user.recovery_codes = stored
    user.totp_enabled_at = datetime.datetime.now(datetime.timezone.utc)
    user.session_epoch += 1          # other sessions (signed in without a code) end
    db.commit()
    audit.record(db, "mfa.enabled", "Turned on two-factor sign-in", request=request, actor=user, target=user.username)
    response = _2fa_page(request, user, codes=codes)
    _set_user_cookie(response, user)
    return response


@router.post("/account/2fa/recovery", response_class=HTMLResponse)
async def two_factor_new_codes(request: Request, code: str = Form(""), db: Session = Depends(get_db)):
    user = require_user(request, db)
    set_admin_menu(request, db)
    if not user.has_2fa:
        return RedirectResponse("/account/2fa", status_code=302)
    error = _check_code(request, db, user, code)
    if error:
        db.commit()
        return _2fa_page(request, user, error=error, status_code=400)
    codes, user.recovery_codes = mfa.new_recovery_codes()
    db.commit()
    audit.record(db, "mfa.recovery_regenerated", "Made new recovery codes (the old ones stopped working)",
                 request=request, actor=user, target=user.username)
    return _2fa_page(request, user, codes=codes)


@router.post("/account/2fa/disable", response_class=HTMLResponse)
async def two_factor_disable(request: Request, password: str = Form(""), code: str = Form(""),
                             db: Session = Depends(get_db)):
    user = require_user(request, db)
    set_admin_menu(request, db)
    if not user.has_2fa:
        return RedirectResponse("/account/2fa", status_code=302)
    ip = _client_ip(request)
    if login_blocked(ip, user.username):
        return _2fa_page(request, user, error="Too many failed attempts. Wait a few minutes and try again.", status_code=429)
    if not verify_password(password, user.password_hash):
        record_failure(ip, user.username)
        return _2fa_page(request, user, error="Your password is not correct.", status_code=401)
    error = _check_code(request, db, user, code)
    if error:
        db.commit()
        return _2fa_page(request, user, error=error, status_code=400)
    user.totp_secret = user.totp_enabled_at = user.totp_last_step = user.recovery_codes = None
    db.commit()
    audit.record(db, "mfa.disabled", "Turned off two-factor sign-in", request=request, actor=user, target=user.username)
    return RedirectResponse("/account/2fa", status_code=302)


# --- Portal pages (signed-in users only) ---

@router.get("/", response_class=HTMLResponse)
async def home(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    counts = dict.fromkeys(("pending", "issued", "revoked", "rejected"), 0)
    for (status,) in db.query(CertificateRequest.status).filter(CertificateRequest.user_id == user.id):
        counts[status] = counts.get(status, 0) + 1
    mine = db.query(CertificateRequest).filter(CertificateRequest.user_id == user.id)
    now = datetime.datetime.utcnow()
    recent = mine.order_by(CertificateRequest.submitted_at.desc()).limit(5).all()
    expiring = (mine.filter(CertificateRequest.status == CertStatus.ISSUED,
                            CertificateRequest.expires_at < now + datetime.timedelta(days=30))
                .order_by(CertificateRequest.expires_at).all())
    return templates.TemplateResponse("index.html", {"request": request, "ca_ready": ca_exists(), "counts": counts,
                                                     "recent": recent, "expiring": expiring, "now_naive": now})


@router.get("/generate", response_class=HTMLResponse)
async def generate_page(request: Request, renew: str = "", db: Session = Depends(get_db)):
    user = require_user(request, db)
    cert = _own_request(db, user, renew) if renew else None
    return templates.TemplateResponse("generate.html", {
        "request": request, "user": user, "renew": renewal.prefill(cert) if renewal.can_renew(cert) else None})


@router.get("/submit", response_class=HTMLResponse)
async def submit_form(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    if not ca_exists():
        return RedirectResponse("/", status_code=302)
    return templates.TemplateResponse("submit_csr.html", {"request": request, "user": user, "error": None, "success": None})


@router.post("/submit")
async def submit_csr(
    request: Request,
    requester_department: str = Form(""),
    purpose: str = Form(""),
    csr_file: UploadFile = File(...),
    validity_days: int = Form(365),
    cert_type: str = Form(DEFAULT_CERT_TYPE),
    renews: str = Form(""),
    db: Session = Depends(get_db),
):
    # Detect whether the caller wants JSON (fetch from generate page)
    # or HTML (regular browser form submit from submit_csr page).
    wants_json = "application/json" in request.headers.get("accept", "")

    user = current_user(request, db)
    if not user or user.must_change_password:
        if wants_json:
            return JSONResponse({"error": "Your session has ended. Sign in again (in another tab, to keep this key), then submit."},
                                status_code=401)
        raise login_redirect(request)

    def fail(msg, code=400):
        if wants_json:
            return JSONResponse({"error": msg}, status_code=code)
        return templates.TemplateResponse("submit_csr.html", {"request": request, "user": user, "error": msg, "success": None},
                                          status_code=code)

    if not ca_exists():
        return fail("CA not initialised. Ask your admin to set up the CA first.", 503)

    csr_bytes = await csr_file.read()
    if len(csr_bytes) > 64 * 1024:
        return fail("CSR file too large (max 64 KB).")

    csr_pem = csr_bytes.decode("utf-8", errors="replace").strip()
    if not csr_pem.startswith("-----BEGIN"):
        return fail("Invalid CSR format. Please upload a PEM-encoded CSR file.")

    try:
        csr_info = parse_csr(csr_pem)
    except ValueError as e:
        return fail(f"CSR validation failed: {e}")

    try:
        cert_type = check_cert_type(cert_type, csr_info["sans"])
    except ValueError as e:
        return fail(str(e))

    if validity_days < 1 or validity_days > 3650:
        validity_days = 365

    tracking_id = str(uuid.uuid4())
    cert_req = CertificateRequest(
        tracking_id=tracking_id,
        user_id=user.id,
        # Who is asking comes from the signed-in account, not the form.
        requester_name=user.name,
        requester_email=user.email or "",
        requester_department=(requester_department.strip() or user.department or "")[:255],
        purpose=purpose.strip()[:2000],
        csr_pem=csr_pem,
        common_name=csr_info["common_name"],
        subject_json=json.dumps(csr_info["subject"]),
        sans_json=json.dumps(csr_info["sans"]),
        validity_days=validity_days,
        cert_type=cert_type,
        status=CertStatus.PENDING,
    )
    db.add(cert_req)
    db.commit()
    renewed = _own_request(db, user, renews) if renews else None
    audit.record(db, "certificate.requested",
                 f"Requested a {cert_type} certificate for {csr_info['common_name']} ({validity_days} days)"
                 + (f", renewing serial {renewed.serial_number}" if renewed and renewed.serial_number else ""),
                 request=request, actor=user, target=csr_info["common_name"], target_url=f"/admin/certificate/{cert_req.id}")
    mailer.notify_new_request(db, cert_req)

    if wants_json:
        return JSONResponse({"tracking_id": tracking_id, "common_name": csr_info["common_name"]})

    return templates.TemplateResponse("submit_csr.html", {
        "request": request,
        "user": user,
        "error": None,
        "success": tracking_id,
        "common_name": csr_info["common_name"],
    })


def _own_request(db: Session, user: User, tracking_id: str) -> CertificateRequest | None:
    return db.query(CertificateRequest).filter(
        CertificateRequest.tracking_id == tracking_id,
        CertificateRequest.user_id == user.id,
    ).first()


_STATUS_PER_PAGE = 20


@router.get("/status", response_class=HTMLResponse)
async def status_page(request: Request, id: str = "", status: str = "", page: int = 1, db: Session = Depends(get_db)):
    """The signed-in user's own requests, or one of them in detail."""
    user = require_user(request, db)
    cert_req = _own_request(db, user, id) if id else None
    query = db.query(CertificateRequest).filter(CertificateRequest.user_id == user.id)
    if status in ("pending", "issued", "revoked", "rejected"):
        query = query.filter(CertificateRequest.status == status)
    shown = 0 if cert_req else query.count()
    page, total_pages = paging.clamp(page, shown, _STATUS_PER_PAGE)
    my_requests = [] if cert_req else (query.order_by(CertificateRequest.submitted_at.desc())
                                       .offset((page - 1) * _STATUS_PER_PAGE).limit(_STATUS_PER_PAGE).all())
    tally = dict(db.query(CertificateRequest.status, func.count(CertificateRequest.id))
                 .filter(CertificateRequest.user_id == user.id).group_by(CertificateRequest.status).all())
    return templates.TemplateResponse("status.html", {
        "request": request,
        "now_naive": datetime.datetime.utcnow(),
        "cert_req": cert_req,
        "subject": json.loads(cert_req.subject_json or "{}") if cert_req else {},
        "sans": json.loads(cert_req.sans_json or "[]") if cert_req else [],
        "query_id": id,
        "not_found": bool(id and not cert_req),
        "status_filter": status,
        "my_requests": my_requests,
        "shown": shown, "page": page, "total_pages": total_pages, "per_page": _STATUS_PER_PAGE,
        "tally": {str(getattr(k, "value", k)): v for k, v in tally.items()},
    })


@router.get("/download/{tracking_id}")
async def download_cert(tracking_id: str, request: Request, format: str = "crt", db: Session = Depends(get_db)):
    user = require_user(request, db)
    cert_req = _own_request(db, user, tracking_id)
    if not cert_req or cert_req.status != CertStatus.ISSUED or not cert_req.certificate_pem:
        raise HTTPException(status_code=404, detail="Certificate not found or not yet issued")

    content, filename = certificate_file(cert_req, format)
    return Response(
        content=content,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _guide_access(request: Request, db: Session) -> None:
    """Guides: for any signed-in account. Administrators see them in the admin layout."""
    require_user(request, db)
    set_admin_menu(request, db)


@router.get("/guide", response_class=HTMLResponse)
async def user_guide(request: Request, db: Session = Depends(get_db)):
    """How to use CertLedger. Administrators also get the admin section, inside the admin layout."""
    user = require_user(request, db)
    set_admin_menu(request, db)
    return templates.TemplateResponse("guide.html", {
        "request": request, "user": user, "ca_ready": ca_exists(), "crl_url": CRL_URL_PUBLIC,
    })


@router.get("/trust", response_class=HTMLResponse)
async def trust_page(request: Request, db: Session = Depends(get_db)):
    _guide_access(request, db)
    ca = get_ca_info() if ca_exists() else None
    return templates.TemplateResponse("trust.html", {"request": request, "ca_ready": bool(ca),
                                                     "ca_name": ca["common_name"] if ca else "", "ca_sha256": ca["sha256"] if ca else ""})


@router.get("/mtls", response_class=HTMLResponse)
async def mtls_guide(request: Request, db: Session = Depends(get_db)):
    _guide_access(request, db)
    return templates.TemplateResponse("mtls.html", {"request": request, "ca_ready": ca_exists()})


# --- Public: the CA certificate and revocation list ---
# Servers and clients fetch these unattended to check certificates, so they
# need no sign-in. Both are public by design (and signed by the CA).

@router.get("/ca.crt")
async def download_ca_cert():
    if not os.path.exists(CA_CERT_PATH):
        raise HTTPException(status_code=404, detail="CA not initialized")
    with open(CA_CERT_PATH, "rb") as f:
        ca_pem = f.read()
    return Response(
        content=ca_pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="ca.crt"'},
    )


def _crl(db: Session, der: bool) -> bytes:
    revoked = db.query(CertificateRequest).filter(
        CertificateRequest.status == CertStatus.REVOKED,
        CertificateRequest.serial_number.isnot(None),
    ).all()
    return generate_crl([{"serial": r.serial_number, "revoked_at": r.revoked_at} for r in revoked], der=der)


@router.get("/crl.pem")
async def public_crl_pem(db: Session = Depends(get_db)):
    if not ca_exists():
        raise HTTPException(status_code=404, detail="CA not initialized")
    return Response(content=_crl(db, der=False), media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="crl.pem"', "Cache-Control": "no-cache"})


@router.get("/crl.der")
async def public_crl_der(db: Session = Depends(get_db)):
    if not ca_exists():
        raise HTTPException(status_code=404, detail="CA not initialized")
    return Response(content=_crl(db, der=True), media_type="application/pkix-crl",
                    headers={"Content-Disposition": 'attachment; filename="crl.der"', "Cache-Control": "no-cache"})
