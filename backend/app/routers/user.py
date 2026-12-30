import os
import re
import uuid
import json
import datetime
from fastapi import APIRouter, Request, Form, UploadFile, File, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import CertificateRequest, CertStatus, User
from ..ca_ops import parse_csr, ca_exists, check_cert_type, generate_crl, CA_CERT_PATH, DEFAULT_CERT_TYPE
from ..ca_ops import CRL_URL as CRL_URL_PUBLIC
from ..auth import (USER_COOKIE, LEGACY_ADMIN_COOKIE, SESSION_MAX_AGE, create_user_token, verify_password,
                    hash_password, password_problem, DUMMY_PASSWORD_HASH)
from ..portal import (current_user, require_user, safe_next, login_redirect, home_for, set_admin_menu,
                      login_blocked, record_failure, clear_failures)
from .admin import _client_ip

router = APIRouter()
templates = Jinja2Templates(directory="templates")


def _set_user_cookie(response, user: User) -> None:
    response.set_cookie(USER_COOKIE, create_user_token(user.id, user.session_epoch, user.password_hash),
                        httponly=True, secure=True, samesite="lax", max_age=SESSION_MAX_AGE)


# --- Sign in / out / password ---

def _login_page(request: Request, login: str = "", next: str = "", error: str | None = None,
                notice: str | None = None, status_code: int = 200):
    return templates.TemplateResponse("login.html", {
        "request": request, "login": login, "next": next, "error": error, "notice": notice, "ca_ready": ca_exists(),
    }, status_code=status_code)


_NOTICES = {
    "signed-out": "You have been signed out.",
    "restored": "The backup was restored. Sign in with an account from the backup.",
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
        return _login_page(request, login, next, "Wrong username, email or password.", status_code=401)
    if not user.is_active:
        return _login_page(request, login, next, "This account is disabled. Contact your CA administrator.", status_code=403)

    clear_failures(ip, login)
    user.last_login_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    if user.must_change_password:
        target = "/account/password"
    elif next and (user.is_admin or not next.startswith("/admin")):
        target = next
    else:
        target = home_for(user)
    response = RedirectResponse(target, status_code=302)
    _set_user_cookie(response, user)
    response.delete_cookie(LEGACY_ADMIN_COOKIE, httponly=True, secure=True, samesite="lax")
    return response


def signed_out(notice: str = "signed-out") -> RedirectResponse:
    response = RedirectResponse(f"/login?notice={notice}", status_code=302)
    for cookie in (USER_COOKIE, LEGACY_ADMIN_COOKIE):
        response.delete_cookie(cookie, httponly=True, secure=True, samesite="lax")
    return response


@router.get("/logout")
async def logout():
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

    def fail(msg, code=400):
        return templates.TemplateResponse("account_password.html", {"request": request, "user": user, "error": msg, "done": False},
                                          status_code=code)
    if login_blocked(ip, user.username):
        return fail("Too many failed attempts. Wait a few minutes and try again.", 429)
    if not verify_password(current_password, user.password_hash):
        record_failure(ip, user.username)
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
    response = templates.TemplateResponse("account_password.html", {"request": request, "user": user, "error": None, "done": True})
    _set_user_cookie(response, user)  # ...but keeps this one
    return response


# --- Portal pages (signed-in users only) ---

@router.get("/", response_class=HTMLResponse)
async def home(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    counts = dict.fromkeys(("pending", "issued", "revoked", "rejected"), 0)
    for (status,) in db.query(CertificateRequest.status).filter(CertificateRequest.user_id == user.id):
        counts[status] = counts.get(status, 0) + 1
    return templates.TemplateResponse("index.html", {"request": request, "ca_ready": ca_exists(), "counts": counts})


@router.get("/generate", response_class=HTMLResponse)
async def generate_page(request: Request, db: Session = Depends(get_db)):
    user = require_user(request, db)
    return templates.TemplateResponse("generate.html", {"request": request, "user": user})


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


@router.get("/status", response_class=HTMLResponse)
async def status_page(request: Request, id: str = "", status: str = "", db: Session = Depends(get_db)):
    """The signed-in user's own requests, or one of them in detail."""
    user = require_user(request, db)
    cert_req = _own_request(db, user, id) if id else None
    query = db.query(CertificateRequest).filter(CertificateRequest.user_id == user.id)
    if status in ("pending", "issued", "revoked", "rejected"):
        query = query.filter(CertificateRequest.status == status)
    my_requests = [] if cert_req else query.order_by(CertificateRequest.submitted_at.desc()).all()
    return templates.TemplateResponse("status.html", {
        "request": request,
        "cert_req": cert_req,
        "subject": json.loads(cert_req.subject_json or "{}") if cert_req else {},
        "sans": json.loads(cert_req.sans_json or "[]") if cert_req else [],
        "query_id": id,
        "not_found": bool(id and not cert_req),
        "status_filter": status,
        "my_requests": my_requests,
    })


@router.get("/download/{tracking_id}")
async def download_cert(tracking_id: str, request: Request, format: str = "crt", db: Session = Depends(get_db)):
    user = require_user(request, db)
    cert_req = _own_request(db, user, tracking_id)
    if not cert_req or cert_req.status != CertStatus.ISSUED or not cert_req.certificate_pem:
        raise HTTPException(status_code=404, detail="Certificate not found or not yet issued")

    # common_name comes from the (attacker-controlled) CSR subject, so restrict
    # the download filename to a safe character set to prevent header injection
    # / Content-Disposition breakout.
    base = cert_req.common_name or tracking_id
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._") or tracking_id
    content = cert_req.certificate_pem
    filename = f"{safe}.crt"
    if format == "chain":
        # Certificate followed by the CA: what servers send, so clients that
        # trust the CA can build the chain.
        with open(CA_CERT_PATH) as f:
            content = cert_req.certificate_pem.rstrip() + "\n" + f.read()
        filename = f"{safe}.fullchain.pem"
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
    return templates.TemplateResponse("trust.html", {"request": request, "ca_ready": ca_exists()})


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
