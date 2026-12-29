import re
import json
import time
import uuid
import datetime
from urllib.parse import urlsplit
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import func

from ..database import get_db
from ..models import CertificateRequest, CertStatus, User
from .. import backup as ca_backup
from ..ca_ops import (ca_exists, init_ca, sign_csr, get_ca_info, generate_crl, parse_csr,
                      check_cert_type, CA_CERT_PATH, CERT_TYPES, DEFAULT_CERT_TYPE)
from ..auth import (create_session_token, verify_session_token, check_password, hash_password,
                    password_problem, generate_password)

router = APIRouter(prefix="/admin")
templates = Jinja2Templates(directory="templates")

REVOCATION_REASONS = [
    "Unspecified",
    "Key Compromise",
    "CA Compromise",
    "Affiliation Changed",
    "Superseded",
    "Cessation of Operation",
    "Certificate Hold",
]


# --- Login brute-force throttling (in-memory; single uvicorn worker) ---
_LOGIN_WINDOW = 300      # seconds
_LOGIN_MAX_FAILS = 5     # failed attempts per window per client IP
_login_fails: dict[str, list[float]] = {}


def _client_ip(request: Request) -> str:
    # nginx sets X-Real-IP to the address it received the connection from
    # ($remote_addr). X-Forwarded-For can't be used: its first entry is
    # whatever the client chose to send, so it would let anyone dodge the
    # sign-in throttle by varying it.
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return request.client.host if request.client else "unknown"


def _login_rate_limited(ip: str) -> bool:
    now = time.time()
    recent = [t for t in _login_fails.get(ip, []) if now - t < _LOGIN_WINDOW]
    _login_fails[ip] = recent
    return len(recent) >= _LOGIN_MAX_FAILS


def _record_login_failure(ip: str) -> None:
    _login_fails.setdefault(ip, []).append(time.time())


def get_admin(request: Request):
    token = request.cookies.get("session")
    if not token or not verify_session_token(token):
        return None
    return True


def require_admin(request: Request):
    if not get_admin(request):
        raise HTTPException(status_code=302, headers={"Location": "/admin/login"})
    return True


# --- Auth ---

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if get_admin(request):
        return RedirectResponse("/admin/dashboard", status_code=302)
    return templates.TemplateResponse("admin/login.html", {"request": request, "error": None})


@router.post("/login", response_class=HTMLResponse)
async def login(request: Request, password: str = Form(...)):
    ip = _client_ip(request)
    if _login_rate_limited(ip):
        return templates.TemplateResponse("admin/login.html", {
            "request": request,
            "error": "Too many failed attempts. Please wait a few minutes and try again.",
        }, status_code=429)

    if check_password(password):
        _login_fails.pop(ip, None)  # reset on success
        token = create_session_token()
        response = RedirectResponse("/admin/dashboard", status_code=302)
        response.set_cookie(
            "session", token,
            httponly=True, secure=True, samesite="lax", max_age=3600 * 8,
        )
        return response

    _record_login_failure(ip)
    return templates.TemplateResponse("admin/login.html", {
        "request": request,
        "error": "Invalid password",
    }, status_code=401)


@router.get("/logout")
async def logout():
    response = RedirectResponse("/admin/login", status_code=302)
    response.delete_cookie("session", httponly=True, secure=True, samesite="lax")
    return response


# --- CA Setup ---

@router.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request, _=Depends(require_admin)):
    if ca_exists():
        return RedirectResponse("/admin/dashboard", status_code=302)
    return templates.TemplateResponse("admin/setup.html", {"request": request, "error": None, "restore_error": None})


@router.post("/setup", response_class=HTMLResponse)
async def setup_ca(
    request: Request,
    ca_cn: str = Form(...),
    ca_org: str = Form(...),
    ca_country: str = Form(...),
    validity_days: int = Form(3650),
    _=Depends(require_admin),
):
    if ca_exists():
        return RedirectResponse("/admin/dashboard", status_code=302)
    try:
        init_ca(common_name=ca_cn, org=ca_org, country=ca_country, validity_days=validity_days)
        return RedirectResponse("/admin/dashboard", status_code=302)
    except Exception as e:
        return templates.TemplateResponse("admin/setup.html", {
            "request": request,
            "error": str(e),
            "restore_error": None,
        })


@router.post("/setup/restore", response_class=HTMLResponse)
async def restore_ca(
    request: Request,
    backup_file: UploadFile = File(...),
    passphrase: str = Form(...),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    if ca_exists():
        return RedirectResponse("/admin/dashboard", status_code=302)
    try:
        blob = await backup_file.read()
        manifest = ca_backup.restore(db, ca_backup.read_backup(blob, passphrase))
    except ca_backup.BackupError as e:
        return templates.TemplateResponse("admin/setup.html", {"request": request, "error": None, "restore_error": str(e)},
                                          status_code=400)
    ca_backup.record_backup(manifest)   # the restored state is exactly what this backup holds
    counts = manifest.get("counts", {})
    return RedirectResponse(f"/admin/backup?restored={counts.get('certificate_requests', 0)}-{counts.get('users', 0)}",
                            status_code=302)


# --- Dashboard ---

@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    search: str = "",
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    if not ca_exists():
        return RedirectResponse("/admin/setup", status_code=302)

    counts = {
        "pending": db.query(func.count(CertificateRequest.id)).filter(CertificateRequest.status == CertStatus.PENDING).scalar(),
        "issued": db.query(func.count(CertificateRequest.id)).filter(CertificateRequest.status == CertStatus.ISSUED).scalar(),
        "revoked": db.query(func.count(CertificateRequest.id)).filter(CertificateRequest.status == CertStatus.REVOKED).scalar(),
        "rejected": db.query(func.count(CertificateRequest.id)).filter(CertificateRequest.status == CertStatus.REJECTED).scalar(),
    }

    now = datetime.datetime.now(datetime.timezone.utc)
    expiring_soon = db.query(CertificateRequest).filter(
        CertificateRequest.status == CertStatus.ISSUED,
        CertificateRequest.expires_at <= (now + datetime.timedelta(days=30)),
        CertificateRequest.expires_at > now,
    ).order_by(CertificateRequest.expires_at).limit(5).all()

    recent_query = db.query(CertificateRequest)
    if search:
        like = f"%{search}%"
        recent_query = recent_query.filter(
            (CertificateRequest.common_name.ilike(like)) |
            (CertificateRequest.requester_name.ilike(like)) |
            (CertificateRequest.requester_email.ilike(like))
        )
    recent_query = recent_query.order_by(CertificateRequest.submitted_at.desc())
    recent = recent_query.limit(20 if search else 8).all()
    recent_total = recent_query.count() if search else None

    ca_info = get_ca_info()

    return templates.TemplateResponse("admin/dashboard.html", {
        "request": request,
        "backup": ca_backup.backup_status(db),
        "counts": counts,
        "expiring_soon": expiring_soon,
        "recent": recent,
        "recent_total": recent_total,
        "search": search,
        "ca_info": ca_info,
        "now_dt": now,
    })


# --- Pending Requests ---

@router.get("/pending", response_class=HTMLResponse)
async def pending_list(
    request: Request,
    search: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    query = db.query(CertificateRequest).filter(
        CertificateRequest.status == CertStatus.PENDING
    )
    if search:
        like = f"%{search}%"
        query = query.filter(
            (CertificateRequest.common_name.ilike(like)) |
            (CertificateRequest.requester_name.ilike(like)) |
            (CertificateRequest.requester_email.ilike(like))
        )
    query = query.order_by(CertificateRequest.submitted_at.asc())

    total = query.count()
    total_pages = max(1, (total + _PER_PAGE - 1) // _PER_PAGE)
    page = max(1, min(page, total_pages))
    requests = query.offset((page - 1) * _PER_PAGE).limit(_PER_PAGE).all()

    return templates.TemplateResponse("admin/pending.html", {
        "request": request,
        "requests": requests,
        "search": search,
        "page": page,
        "total": total,
        "total_pages": total_pages,
        "per_page": _PER_PAGE,
        "page_range": _page_range(page, total_pages),
    })


# --- All Certificates ---

_PER_PAGE = 20


def _page_range(page: int, total_pages: int) -> list:
    if total_pages <= 7:
        return list(range(1, total_pages + 1))
    pages: list = [1]
    w_start = max(2, page - 1)
    w_end = min(total_pages - 1, page + 1)
    if w_start > 2:
        pages.append(None)
    pages.extend(range(w_start, w_end + 1))
    if w_end < total_pages - 1:
        pages.append(None)
    pages.append(total_pages)
    return pages


@router.get("/certificates", response_class=HTMLResponse)
async def certificates_list(
    request: Request,
    status: str = "",
    search: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    query = db.query(CertificateRequest)
    if status:
        query = query.filter(CertificateRequest.status == status)
    if search:
        like = f"%{search}%"
        query = query.filter(
            (CertificateRequest.common_name.ilike(like)) |
            (CertificateRequest.requester_name.ilike(like)) |
            (CertificateRequest.requester_email.ilike(like))
        )
    query = query.order_by(CertificateRequest.submitted_at.desc())

    total = query.count()
    total_pages = max(1, (total + _PER_PAGE - 1) // _PER_PAGE)
    page = max(1, min(page, total_pages))
    certs = query.offset((page - 1) * _PER_PAGE).limit(_PER_PAGE).all()

    return templates.TemplateResponse("admin/certificates.html", {
        "request": request,
        "certs": certs,
        "filter_status": status,
        "search": search,
        "statuses": list(CertStatus),
        "page": page,
        "total": total,
        "total_pages": total_pages,
        "per_page": _PER_PAGE,
        "page_range": _page_range(page, total_pages),
        "now_naive": datetime.datetime.utcnow(),
    })


# --- Certificate Detail ---

@router.get("/certificate/{cert_id}", response_class=HTMLResponse)
async def certificate_detail(
    cert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    cert_req = db.query(CertificateRequest).filter(CertificateRequest.id == cert_id).first()
    if not cert_req:
        raise HTTPException(status_code=404, detail="Request not found")

    subject = json.loads(cert_req.subject_json or "{}")
    sans = json.loads(cert_req.sans_json or "[]")

    return templates.TemplateResponse("admin/certificate_detail.html", {
        "request": request,
        "owner": db.get(User, cert_req.user_id) if cert_req.user_id else None,
        "cert_req": cert_req,
        "subject": subject,
        "sans": sans,
        "revocation_reasons": REVOCATION_REASONS,
        "now_naive": datetime.datetime.utcnow(),
    })


# --- Sign Certificate ---

@router.post("/certificate/{cert_id}/sign", response_class=HTMLResponse)
async def sign_certificate(
    cert_id: int,
    request: Request,
    admin_notes: str = Form(""),
    cert_type: str = Form(""),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    cert_req = db.query(CertificateRequest).filter(CertificateRequest.id == cert_id).first()
    if not cert_req:
        raise HTTPException(status_code=404, detail="Request not found")

    if cert_req.status != CertStatus.PENDING:
        raise HTTPException(status_code=400, detail="Only pending requests can be signed")

    # The admin may change the type the requester asked for before signing.
    chosen_type = cert_type or cert_req.cert_type or DEFAULT_CERT_TYPE
    try:
        cert_pem, serial, issued_at, expires_at = sign_csr(cert_req.csr_pem, cert_req.validity_days or 365, chosen_type)
    except Exception as e:
        subject = json.loads(cert_req.subject_json or "{}")
        sans = json.loads(cert_req.sans_json or "[]")
        return templates.TemplateResponse("admin/certificate_detail.html", {
            "request": request,
            "cert_req": cert_req,
            "subject": subject,
            "sans": sans,
            "revocation_reasons": REVOCATION_REASONS,
            "error": f"Signing failed: {e}",
        })

    now = datetime.datetime.now(datetime.timezone.utc)
    cert_req.certificate_pem = cert_pem
    cert_req.cert_type = chosen_type
    cert_req.serial_number = str(serial)
    cert_req.issued_at = issued_at
    cert_req.expires_at = expires_at
    cert_req.reviewed_at = now
    cert_req.status = CertStatus.ISSUED
    cert_req.admin_notes = admin_notes.strip() or cert_req.admin_notes
    db.commit()

    return RedirectResponse(f"/admin/certificate/{cert_id}", status_code=302)


# --- Reject Request ---

@router.post("/certificate/{cert_id}/reject")
async def reject_certificate(
    cert_id: int,
    request: Request,
    admin_notes: str = Form(""),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    cert_req = db.query(CertificateRequest).filter(CertificateRequest.id == cert_id).first()
    if not cert_req:
        raise HTTPException(status_code=404, detail="Not found")

    if cert_req.status != CertStatus.PENDING:
        raise HTTPException(status_code=400, detail="Only pending requests can be rejected")

    now = datetime.datetime.now(datetime.timezone.utc)
    cert_req.status = CertStatus.REJECTED
    cert_req.reviewed_at = now
    cert_req.admin_notes = admin_notes.strip()
    db.commit()

    return RedirectResponse(f"/admin/certificate/{cert_id}", status_code=302)


# --- Revoke Certificate ---

@router.post("/certificate/{cert_id}/revoke")
async def revoke_certificate(
    cert_id: int,
    request: Request,
    revocation_reason: str = Form("Unspecified"),
    admin_notes: str = Form(""),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    cert_req = db.query(CertificateRequest).filter(CertificateRequest.id == cert_id).first()
    if not cert_req:
        raise HTTPException(status_code=404, detail="Not found")

    if cert_req.status != CertStatus.ISSUED:
        raise HTTPException(status_code=400, detail="Only issued certificates can be revoked")

    now = datetime.datetime.now(datetime.timezone.utc)
    cert_req.status = CertStatus.REVOKED
    cert_req.revoked_at = now
    cert_req.revocation_reason = revocation_reason
    if admin_notes:
        cert_req.admin_notes = admin_notes.strip()
    db.commit()

    return RedirectResponse(f"/admin/certificate/{cert_id}", status_code=302)


# --- Delete Revoked Certificate ---

@router.post("/certificate/{cert_id}/delete")
async def delete_certificate(
    cert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    cert_req = db.query(CertificateRequest).filter(CertificateRequest.id == cert_id).first()
    if not cert_req:
        raise HTTPException(status_code=404, detail="Not found")

    # Only pending, revoked, or rejected records may be permanently deleted
    # (an issued cert must be revoked first).
    if cert_req.status not in (CertStatus.PENDING, CertStatus.REVOKED, CertStatus.REJECTED):
        raise HTTPException(status_code=400, detail="Only pending, revoked, or rejected certificates can be deleted")

    # A revoked cert must stay on the CRL until it expires; removing it early
    # would silently un-revoke it. Pending and rejected requests were never issued
    # (no serial, not on the CRL), so they can be deleted at any time.
    if cert_req.status == CertStatus.REVOKED:
        now = datetime.datetime.utcnow()
        if cert_req.expires_at is None or cert_req.expires_at > now:
            raise HTTPException(
                status_code=400,
                detail="A revoked certificate can only be deleted after it has expired",
            )

    status_value = getattr(cert_req.status, "value", cert_req.status)
    db.delete(cert_req)
    db.commit()

    # Pending records live on their own workflow page; everything else returns
    # to the unfiltered certificates list (no status pre-selected in the filter).
    if status_value == CertStatus.PENDING.value:
        return RedirectResponse("/admin/pending", status_code=302)
    return RedirectResponse("/admin/certificates", status_code=302)


# --- CA Info ---

@router.get("/ca-info", response_class=HTMLResponse)
async def ca_info_page(request: Request, _=Depends(require_admin)):
    ca_info = get_ca_info()
    return templates.TemplateResponse("admin/ca_info.html", {
        "request": request,
        "ca_info": ca_info,
    })


# --- CRL Download ---

@router.get("/crl.pem")
async def download_crl(db: Session = Depends(get_db), _=Depends(require_admin)):
    revoked = db.query(CertificateRequest).filter(
        CertificateRequest.status == CertStatus.REVOKED,
        CertificateRequest.serial_number.isnot(None),
    ).all()

    entries = [{"serial": r.serial_number, "revoked_at": r.revoked_at} for r in revoked]
    crl_pem = generate_crl(entries)

    return Response(
        content=crl_pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="crl.pem"'},
    )


# --- Issue directly (admin generates the key in the browser; signed at once) ---

@router.get("/issue", response_class=HTMLResponse)
async def issue_page(request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    if not ca_exists():
        return RedirectResponse("/admin/setup", status_code=302)
    users = db.query(User).filter(User.is_active.is_(True)).order_by(User.name).all()
    return templates.TemplateResponse("admin/issue.html", {"request": request, "users": users})


def _same_origin(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True   # not sent by browsers for same-origin in some cases; SameSite cookie still applies
    host = (request.headers.get("host") or "").split(":")[0]
    return urlsplit(origin).hostname == host


@router.post("/issue")
async def issue_certificate(request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    if not _same_origin(request):
        return JSONResponse({"error": "Cross-origin request refused"}, status_code=403)
    if not ca_exists():
        return JSONResponse({"error": "Set up the CA first"}, status_code=503)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Expected a JSON body"}, status_code=400)

    csr_pem = str(body.get("csr_pem") or "").strip()
    name = str(body.get("requester_name") or "").strip()
    email = str(body.get("requester_email") or "").strip().lower()
    # Optionally linked to a portal account: the user then sees it under My Certificates.
    owner = None
    if body.get("user_id"):
        try:
            owner = db.get(User, int(body["user_id"]))
        except (TypeError, ValueError):
            owner = None
        if not owner:
            return JSONResponse({"error": "That user account no longer exists"}, status_code=400)
        name, email = owner.name, owner.email
    if not csr_pem.startswith("-----BEGIN") or len(csr_pem) > 64 * 1024:
        return JSONResponse({"error": "A PEM certificate request (CSR) is required"}, status_code=400)
    if not name or not email or "@" not in email or len(name) > 255 or len(email) > 255:
        return JSONResponse({"error": "Enter who the certificate is for: a name and an email address"}, status_code=400)
    try:
        validity_days = int(body.get("validity_days") or 365)
    except (TypeError, ValueError):
        validity_days = 365
    validity_days = min(max(validity_days, 1), 3650)

    try:
        csr_info = parse_csr(csr_pem)
        cert_type = check_cert_type(str(body.get("cert_type") or ""), csr_info["sans"])
        cert_pem, serial, issued_at, expires_at = sign_csr(csr_pem, validity_days, cert_type)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)

    now = datetime.datetime.now(datetime.timezone.utc)
    cert_req = CertificateRequest(
        tracking_id=str(uuid.uuid4()),
        user_id=owner.id if owner else None,
        requester_name=name,
        requester_email=email,
        requester_department=str(body.get("requester_department") or "").strip()[:255],
        purpose=str(body.get("purpose") or "").strip()[:2000],
        csr_pem=csr_pem,
        common_name=csr_info["common_name"],
        subject_json=json.dumps(csr_info["subject"]),
        sans_json=json.dumps(csr_info["sans"]),
        validity_days=validity_days,
        cert_type=cert_type,
        status=CertStatus.ISSUED,
        certificate_pem=cert_pem,
        serial_number=str(serial),
        issued_at=issued_at,
        expires_at=expires_at,
        reviewed_at=now,
        admin_notes="Issued directly by the admin",
    )
    db.add(cert_req)
    db.commit()
    with open(CA_CERT_PATH) as f:
        ca_pem = f.read()
    return JSONResponse({
        "id": cert_req.id, "tracking_id": cert_req.tracking_id, "common_name": csr_info["common_name"],
        "cert_type": cert_type, "serial": str(serial), "expires_at": expires_at.isoformat(),
        "certificate_pem": cert_pem, "ca_pem": ca_pem,
    })


# --- Portal user accounts ---

USER_FILTERS = ("active", "invited", "disabled")


def _user_state(u: User) -> str:
    if not u.is_active:
        return "disabled"
    return "invited" if u.must_change_password else "active"


def _users_page(request: Request, db: Session, q: str = "", status: str = "", **extra):
    counts = dict(db.query(CertificateRequest.user_id, func.count(CertificateRequest.id))
                  .filter(CertificateRequest.user_id.isnot(None)).group_by(CertificateRequest.user_id).all())
    everyone = db.query(User).order_by(User.is_active.desc(), User.name).all()
    tally = {f: sum(1 for u in everyone if _user_state(u) == f) for f in USER_FILTERS}
    q = q.strip()[:100]
    needle = q.lower()
    users = [u for u in everyone
             if (status not in USER_FILTERS or _user_state(u) == status)
             and (not needle or needle in u.name.lower() or needle in u.email or needle in (u.department or "").lower())]
    ctx = {"request": request, "users": users, "total": len(everyone), "tally": tally, "cert_counts": counts,
           "q": q, "status": status if status in USER_FILTERS else "", "state_of": _user_state,
           "error": None, "notice": None, "temp_password": None, "temp_for": None}
    ctx.update(extra)
    return templates.TemplateResponse("admin/users.html", ctx, status_code=400 if extra.get("error") else 200)


@router.get("/users", response_class=HTMLResponse)
async def users_list(request: Request, q: str = "", status: str = "", db: Session = Depends(get_db), _=Depends(require_admin)):
    return _users_page(request, db, q=q, status=status)


def _user_form(request: Request, form: dict | None = None, errors: dict | None = None, status_code: int = 200):
    return templates.TemplateResponse("admin/user_form.html", {
        "request": request, "form": form or {"password_mode": "generate"}, "errors": errors or {},
    }, status_code=status_code)


@router.get("/users/new", response_class=HTMLResponse)
async def new_user_page(request: Request, _=Depends(require_admin)):
    return _user_form(request)


@router.post("/users", response_class=HTMLResponse)
async def create_user(
    request: Request,
    name: str = Form(""),
    email: str = Form(""),
    department: str = Form(""),
    password_mode: str = Form("generate"),
    password: str = Form(""),
    confirm_password: str = Form(""),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    name, email, department = name.strip()[:255], email.strip().lower()[:255], department.strip()[:255]
    mode = "set" if password_mode == "set" else "generate"
    form = {"name": name, "email": email, "department": department, "password_mode": mode}
    errors = {}
    if not name:
        errors["name"] = "Enter the person's full name."
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors["email"] = "Enter a valid email address: they sign in with it."
    elif db.query(User).filter(User.email == email).first():
        errors["email"] = f"An account for {email} already exists."
    if mode == "set":
        problem = password_problem(password, email)
        if problem:
            errors["password"] = problem
        elif password != confirm_password:
            errors["confirm_password"] = "The passwords don't match."
    if errors:
        return _user_form(request, form, errors, status_code=400)

    temp = password if mode == "set" else generate_password()
    user = User(name=name, email=email, department=department or None,
                password_hash=hash_password(temp), must_change_password=True)
    db.add(user)
    db.commit()
    return templates.TemplateResponse("admin/user_created.html", {
        "request": request, "user": user, "temp_password": temp if mode == "generate" else None,
    })


def _get_user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.post("/users/{user_id}/toggle", response_class=HTMLResponse)
async def toggle_user(user_id: int, request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    user.is_active = not user.is_active
    user.session_epoch += 1            # signs them out now when disabling
    db.commit()
    return _users_page(request, db, notice=f"{user.name} {'enabled' if user.is_active else 'disabled'}."
                       + ("" if user.is_active else " They are signed out and can't sign in."))


@router.post("/users/{user_id}/reset", response_class=HTMLResponse)
async def reset_user_password(user_id: int, request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    password = generate_password()
    user.password_hash = hash_password(password)
    user.must_change_password = True
    user.session_epoch += 1
    db.commit()
    return _users_page(request, db, notice=f"Password reset for {user.name}. Their other sessions are signed out.",
                       temp_password=password, temp_for=user)


@router.post("/users/{user_id}/delete", response_class=HTMLResponse)
async def delete_user(user_id: int, request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    name = user.name
    # Their requests and certificates stay in the ledger (and on the CRL if
    # revoked); they are only unlinked from the account.
    db.query(CertificateRequest).filter(CertificateRequest.user_id == user.id).update({"user_id": None})
    db.delete(user)
    db.commit()
    return _users_page(request, db, notice=f"Account for {name} deleted. Their certificates remain in the ledger.")


# --- CA backup (encrypted download; the passphrase is never stored) ---

@router.get("/backup", response_class=HTMLResponse)
async def backup_page(request: Request, restored: str = "", db: Session = Depends(get_db), _=Depends(require_admin)):
    if not ca_exists():
        return RedirectResponse("/admin/setup", status_code=302)
    return templates.TemplateResponse("admin/backup.html", {
        "request": request, "status": ca_backup.backup_status(db), "error": None, "restored": restored,
        "ca_info": get_ca_info(), "min_len": ca_backup.MIN_PASSPHRASE, "iterations": ca_backup.PBKDF2_ITERATIONS,
    })


@router.post("/backup")
async def download_backup(
    request: Request,
    passphrase: str = Form(...),
    confirm_passphrase: str = Form(...),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    def fail(msg):
        return templates.TemplateResponse("admin/backup.html", {
            "request": request, "status": ca_backup.backup_status(db), "error": msg, "restored": "",
            "ca_info": get_ca_info(), "min_len": ca_backup.MIN_PASSPHRASE, "iterations": ca_backup.PBKDF2_ITERATIONS,
        }, status_code=400)
    if len(passphrase) < ca_backup.MIN_PASSPHRASE:
        return fail(f"Use a passphrase of at least {ca_backup.MIN_PASSPHRASE} characters.")
    if passphrase != confirm_passphrase:
        return fail("The passphrases don't match.")
    try:
        archive, manifest = ca_backup.build_backup(db)
    except ca_backup.BackupError as e:
        return fail(str(e))
    blob = ca_backup.encrypt(archive, passphrase)
    ca_backup.record_backup(manifest)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(content=blob, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="certledger-ca-backup-{stamp}.tar.gz.enc"',
        "Cache-Control": "no-store",
    })
