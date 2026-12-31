import re
import asyncio
import io
import csv
import json
import uuid
import datetime
from urllib.parse import urlsplit
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import func

from ..database import get_db
from ..models import CertificateRequest, CertStatus, User, AuditEvent
from .. import paging, backup as ca_backup
from .. import audit, csrf, mailer, renewal
from ..ca_ops import (certificate_file, ca_exists, init_ca, sign_csr, get_ca_info, generate_crl, parse_csr,
                      check_cert_type, CA_CERT_PATH, CERT_TYPES, DEFAULT_CERT_TYPE, CRL_URL)
from ..auth import (USER_COOKIE, ADMIN_PASSWORD, hash_password, verify_password, password_problem, username_problem,
                    generate_password)
from ..portal import require_admin

router = APIRouter(prefix="/admin", dependencies=[Depends(csrf.verify)])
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


_client_ip = audit.client_ip


# --- Sign-in lives on the shared page (/login); these old addresses forward there ---

@router.get("/login")
async def login_page():
    return RedirectResponse("/login?next=/admin/dashboard", status_code=302)


@router.get("/logout")
async def logout():
    return RedirectResponse("/logout", status_code=302)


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
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    if ca_exists():
        return RedirectResponse("/admin/dashboard", status_code=302)
    try:
        init_ca(common_name=ca_cn, org=ca_org, country=ca_country, validity_days=validity_days)
        audit.record(db, "ca.created", f"Created the CA \"{ca_cn}\" ({ca_org}, {ca_country}), valid {validity_days} days",
                     request=request, target=ca_cn, target_url="/admin/ca-info")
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
    who = request.state.user.username       # this account is replaced by the backup's accounts
    try:
        blob = await backup_file.read()
        manifest = ca_backup.restore(db, ca_backup.read_backup(blob, passphrase))
    except ca_backup.BackupError as e:
        return templates.TemplateResponse("admin/setup.html", {"request": request, "error": None, "restore_error": str(e)},
                                          status_code=400)
    ca_backup.record_backup(manifest)   # the restored state is exactly what this backup holds
    audit.record(db, "ca.restored", "Restored the CA and its records from a backup made "
                 + (manifest.get("created_at") or "?")[:16].replace("T", " ") + " UTC",
                 request=request, actor_name=who, target=manifest.get("ca_subject"), target_url="/admin/ca-info")
    # The accounts are now the backup's: everyone signs in again with one of them.
    response = RedirectResponse("/login?notice=restored", status_code=302)
    response.delete_cookie(USER_COOKIE, httponly=True, secure=True, samesite="lax")
    return response


# --- Dashboard ---

_initial_password_checked: dict[str, bool] = {}     # password hash → still the .env password?


def _admin_with_initial_password(db: Session) -> User | None:
    """The first administrator, if it still signs in with ADMIN_PASSWORD from .env.
    Checked once per password hash (scrypt is deliberately slow)."""
    admin = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).order_by(User.id).first()
    if not admin or not ADMIN_PASSWORD:
        return None
    key = admin.password_hash
    if key not in _initial_password_checked:
        _initial_password_checked.clear()
        _initial_password_checked[key] = verify_password(ADMIN_PASSWORD, key)
    return admin if _initial_password_checked[key] else None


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

    me = request.state.user
    return templates.TemplateResponse("admin/dashboard.html", {
        "request": request,
        "initial_password_admin": _admin_with_initial_password(db),
        "needs_2fa": not me.has_2fa,
        "backup": ca_backup.backup_status(db),
        "counts": counts,
        "expiring_soon": expiring_soon,
        "recent": recent,
        "recent_total": recent_total,
        "search": search,
        "now_naive": now.replace(tzinfo=None),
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
        "now_naive": datetime.datetime.utcnow(),
    })


# --- All Certificates ---

_PER_PAGE = 20


_page_range = paging.page_links


def _certificates_query(db: Session, status: str, search: str):
    query = db.query(CertificateRequest)
    if status in {s.value for s in CertStatus}:
        query = query.filter(CertificateRequest.status == status)
    if search:
        like = f"%{search}%"
        query = query.filter(
            (CertificateRequest.common_name.ilike(like)) |
            (CertificateRequest.requester_name.ilike(like)) |
            (CertificateRequest.requester_email.ilike(like)) |
            (CertificateRequest.serial_number.ilike(like))
        )
    return query.order_by(CertificateRequest.submitted_at.desc())


def _csv_cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime.datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    text = str(getattr(value, "value", value))
    # Spreadsheets run cells that start with these as formulas (CSV injection).
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv_response(name: str, header: list[str], rows) -> Response:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",      # BOM: Excel reads UTF-8
                    headers={"Content-Disposition": f'attachment; filename="certledger-{name}-{stamp}.csv"',
                             "Cache-Control": "no-store"})


@router.get("/certificates.csv")
async def certificates_csv(status: str = "", search: str = "", db: Session = Depends(get_db), _=Depends(require_admin)):
    certs = _certificates_query(db, status, search).all()
    return _csv_response("certificates", [
        "ID", "Common name", "Type", "Status", "Serial", "Subject alternative names", "Requester", "Requester email",
        "Department", "Submitted (UTC)", "Issued (UTC)", "Expires (UTC)", "Revoked (UTC)", "Revocation reason", "Tracking ID",
    ], ([c.id, c.common_name, c.cert_type, c.status, c.serial_number, " ".join(json.loads(c.sans_json or "[]")),
         c.requester_name, c.requester_email, c.requester_department, c.submitted_at, c.issued_at, c.expires_at,
         c.revoked_at, c.revocation_reason, c.tracking_id] for c in certs))


@router.get("/certificates", response_class=HTMLResponse)
async def certificates_list(
    request: Request,
    status: str = "",
    search: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    query = _certificates_query(db, status, search)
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

    return templates.TemplateResponse("admin/certificate_detail.html", _detail_context(db, request, cert_req))


@router.get("/certificate/{cert_id}/download")
async def download_certificate(cert_id: int, format: str = "crt", db: Session = Depends(get_db), _=Depends(require_admin)):
    """Administrators can download any issued certificate (the portal link is owner-only)."""
    cert_req = db.get(CertificateRequest, cert_id)
    if not cert_req or cert_req.status != CertStatus.ISSUED or not cert_req.certificate_pem:
        raise HTTPException(status_code=404, detail="Certificate not found or not issued")
    content, filename = certificate_file(cert_req, format)
    return Response(content=content, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _detail_context(db: Session, request: Request, cert_req: CertificateRequest, **extra) -> dict:
    return {
        "request": request,
        "owner": db.get(User, cert_req.user_id) if cert_req.user_id else None,
        "cert_req": cert_req,
        "subject": json.loads(cert_req.subject_json or "{}"),
        "sans": json.loads(cert_req.sans_json or "[]"),
        "revocation_reasons": REVOCATION_REASONS,
        "now_naive": datetime.datetime.utcnow(),
        "history": db.query(AuditEvent).filter(AuditEvent.target_url == f"/admin/certificate/{cert_req.id}")
                     .order_by(AuditEvent.at, AuditEvent.id).all(),
        **extra,
    }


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
        return templates.TemplateResponse("admin/certificate_detail.html",
                                          _detail_context(db, request, cert_req, error=f"Signing failed: {e}"))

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
    audit.record(db, "certificate.signed",
                 f"Signed a {chosen_type} certificate for {cert_req.common_name}, serial {cert_req.serial_number}",
                 request=request, target=cert_req.common_name, target_url=f"/admin/certificate/{cert_id}")
    mailer.notify_decision(db, cert_req, "signed")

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
    audit.record(db, "certificate.rejected", f"Rejected the request for {cert_req.common_name}"
                 + (f": {cert_req.admin_notes}" if cert_req.admin_notes else ""),
                 request=request, target=cert_req.common_name, target_url=f"/admin/certificate/{cert_id}")
    mailer.notify_decision(db, cert_req, "rejected")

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
    audit.record(db, "certificate.revoked",
                 f"Revoked {cert_req.common_name}, serial {cert_req.serial_number} (reason: {revocation_reason})",
                 request=request, target=cert_req.common_name, target_url=f"/admin/certificate/{cert_id}")
    mailer.notify_decision(db, cert_req, "revoked")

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
    cn, serial = cert_req.common_name, cert_req.serial_number
    db.delete(cert_req)
    db.commit()
    audit.record(db, "certificate.deleted", f"Deleted the {status_value} record for {cn}"
                 + (f", serial {serial}" if serial else ""), request=request, target=cn)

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
        "crl_url": CRL_URL,
        "now": datetime.datetime.now(datetime.timezone.utc),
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
async def issue_page(request: Request, renew: int = 0, db: Session = Depends(get_db), _=Depends(require_admin)):
    if not ca_exists():
        return RedirectResponse("/admin/setup", status_code=302)
    users = db.query(User).filter(User.is_active.is_(True)).order_by(User.name).all()
    cert = db.get(CertificateRequest, renew) if renew else None
    return templates.TemplateResponse("admin/issue.html", {
        "request": request, "users": users, "renew": renewal.prefill(cert) if renewal.can_renew(cert) else None})


def _renewing(db: Session, renews) -> str:
    try:
        old = db.get(CertificateRequest, int(renews)) if renews else None
    except (TypeError, ValueError):
        old = None
    return f", renewing serial {old.serial_number}" if old and old.serial_number else ""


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
    audit.record(db, "certificate.issued",
                 f"Issued a {cert_type} certificate for {csr_info['common_name']} directly"
                 + (f" to {name}" if name else "") + f", serial {serial}" + _renewing(db, body.get("renews")),
                 request=request, target=csr_info["common_name"], target_url=f"/admin/certificate/{cert_req.id}")
    if cert_req.user_id:              # linked to an account: they can download it from the portal
        mailer.notify_decision(db, cert_req, "signed")
    with open(CA_CERT_PATH) as f:
        ca_pem = f.read()
    return JSONResponse({
        "id": cert_req.id, "tracking_id": cert_req.tracking_id, "common_name": csr_info["common_name"],
        "cert_type": cert_type, "serial": str(serial), "expires_at": expires_at.isoformat(),
        "certificate_pem": cert_pem, "ca_pem": ca_pem,
    })


# --- Portal user accounts ---

USER_FILTERS = ("active", "invited", "disabled", "admins")
ROLES = {"user": "User", "admin": "Administrator"}
_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _user_state(u: User) -> str:
    if not u.is_active:
        return "disabled"
    return "invited" if u.must_change_password else "active"


def _matches(u: User, status: str) -> bool:
    if status == "admins":
        return u.is_admin
    return status not in USER_FILTERS or _user_state(u) == status


_USERS_PER_PAGE = 25


def _users_page(request: Request, db: Session, q: str | None = None, status: str | None = None, page: int | None = None,
                **extra):
    # After an action (disable, reset, edit…) stay on the list as it was: the forms post with its filters and page.
    qp = request.query_params
    q = qp.get("q", "") if q is None else q
    status = qp.get("status", "") if status is None else status
    if page is None:
        page = int(qp["page"]) if qp.get("page", "").isdigit() else 1
    counts = dict(db.query(CertificateRequest.user_id, func.count(CertificateRequest.id))
                  .filter(CertificateRequest.user_id.isnot(None)).group_by(CertificateRequest.user_id).all())
    everyone = db.query(User).order_by((User.role == "admin").desc(), User.is_active.desc(), User.name).all()
    tally = {f: sum(1 for u in everyone if _matches(u, f)) for f in USER_FILTERS}
    q = q.strip()[:100]
    needle = q.lower()
    users = [u for u in everyone if _matches(u, status)
             and (not needle or any(needle in (v or "").lower() for v in (u.name, u.username, u.email, u.department)))]
    shown = len(users)
    status = status if status in USER_FILTERS else ""
    page, total_pages = paging.clamp(page, shown, _USERS_PER_PAGE)
    users = users[(page - 1) * _USERS_PER_PAGE: page * _USERS_PER_PAGE]
    ctx = {"request": request, "users": users, "total": len(everyone), "tally": tally, "cert_counts": counts,
           "shown": shown, "page": page, "total_pages": total_pages, "per_page": _USERS_PER_PAGE,
           "q": q, "status": status if status in USER_FILTERS else "", "state_of": _user_state,
           "me": request.state.user, "error": None, "notice": None, "temp_password": None, "temp_for": None,
           "created": None, "add_form": {"password_mode": "generate", "role": "user"}, "add_errors": {},
           "open_add": request.query_params.get("add") == "1", "edit_target": None, "edit_form": {}, "edit_errors": {}}
    edit_id = request.query_params.get("edit", "")
    if edit_id.isdigit() and "edit_target" not in extra:
        target = db.get(User, int(edit_id))
        if target:
            ctx.update(edit_target=target, edit_form=_account_form(target))
    ctx.update(extra)
    failed = extra.get("error") or extra.get("add_errors") or extra.get("edit_errors")
    return templates.TemplateResponse("admin/users.html", ctx, status_code=400 if failed else 200)


@router.get("/users", response_class=HTMLResponse)
async def users_list(request: Request, q: str = "", status: str = "", page: int = 1,
                     db: Session = Depends(get_db), _=Depends(require_admin)):
    return _users_page(request, db, q=q, status=status, page=page)


def _clean_account_fields(db: Session, name: str, username: str, email: str, department: str, role: str,
                          editing: User | None = None) -> tuple[dict, dict]:
    form = {"name": name.strip()[:255], "username": username.strip().lower()[:64],
            "email": email.strip().lower()[:255], "department": department.strip()[:255],
            "role": role if role in ROLES else "user"}
    errors = {}
    if not form["name"]:
        errors["name"] = "Enter the person's full name."
    problem = username_problem(form["username"])
    if problem:
        errors["username"] = problem
    else:
        clash = db.query(User).filter(User.username == form["username"]).first()
        if clash and clash is not editing:
            errors["username"] = f"The username {form['username']} is taken."
    if form["email"]:
        if not _EMAIL_RE.fullmatch(form["email"]):
            errors["email"] = "Enter a valid email address, or leave it empty."
        else:
            clash = db.query(User).filter(User.email == form["email"]).first()
            if clash and clash is not editing:
                errors["email"] = f"An account with {form['email']} already exists."
    return form, errors


def _other_active_admins(db: Session, user: User) -> int:
    return db.query(func.count(User.id)).filter(User.role == "admin", User.is_active.is_(True), User.id != user.id).scalar()


@router.get("/users/new")
async def new_user_page(_=Depends(require_admin)):
    # Adding a user happens in a dialog on the users page; keep old links working.
    return RedirectResponse("/admin/users?add=1", status_code=303)


@router.post("/users", response_class=HTMLResponse)
async def create_user(
    request: Request,
    name: str = Form(""),
    username: str = Form(""),
    email: str = Form(""),
    department: str = Form(""),
    role: str = Form("user"),
    password_mode: str = Form("generate"),
    password: str = Form(""),
    confirm_password: str = Form(""),
    db: Session = Depends(get_db),
    _=Depends(require_admin),
):
    form, errors = _clean_account_fields(db, name, username, email, department, role)
    mode = form["password_mode"] = "set" if password_mode == "set" else "generate"
    if mode == "set":
        problem = password_problem(password, form["username"], form["email"])
        if problem:
            errors["password"] = problem
        elif password != confirm_password:
            errors["confirm_password"] = "The passwords don't match."
    if errors:
        return _users_page(request, db, add_form=form, add_errors=errors)

    temp = password if mode == "set" else generate_password()
    user = User(name=form["name"], username=form["username"], email=form["email"] or None,
                department=form["department"] or None, role=form["role"],
                password_hash=hash_password(temp), must_change_password=True)
    db.add(user)
    db.commit()
    audit.record(db, "user.created", f"Created {ROLES[user.role].lower()} account {user.username} ({user.name})",
                 request=request, target=user.username, target_url=f"/admin/users/{user.id}/edit")
    return _users_page(request, db, created=user, temp_password=temp if mode == "generate" else None, temp_for=user)


def _get_user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


def _account_form(user: User) -> dict:
    return {"name": user.name, "username": user.username, "email": user.email or "",
            "department": user.department or "", "role": user.role}


@router.get("/users/{user_id}/edit")
async def edit_user_page(user_id: int, db: Session = Depends(get_db), _=Depends(require_admin)):
    # Editing happens in a dialog on the users page; keep links (activity log, certificates) working.
    user = _get_user_or_404(db, user_id)
    return RedirectResponse(f"/admin/users?edit={user.id}", status_code=303)


@router.post("/users/{user_id}/edit", response_class=HTMLResponse)
async def edit_user(
    user_id: int,
    request: Request,
    name: str = Form(""),
    username: str = Form(""),
    email: str = Form(""),
    department: str = Form(""),
    role: str = Form("user"),
    db: Session = Depends(get_db),
    me: User = Depends(require_admin),
):
    user = _get_user_or_404(db, user_id)
    form, errors = _clean_account_fields(db, name, username, email, department, role, editing=user)
    if user.is_admin and form["role"] != "admin":
        if user.id == me.id:
            errors["role"] = "You can't remove your own administrator role. Ask another administrator."
        elif user.is_active and not _other_active_admins(db, user):
            errors["role"] = "This is the only active administrator. Make someone else an administrator first."
    if errors:
        return _users_page(request, db, edit_target=user, edit_form=form, edit_errors=errors)
    before = {"name": user.name, "username": user.username, "email": user.email or "",
              "department": user.department or "", "role": user.role}
    user.name, user.username, user.email = form["name"], form["username"], form["email"] or None
    user.department, user.role = form["department"] or None, form["role"]
    db.commit()
    changes = [f"{k} {before[k] or '(none)'} → {form[k] or '(none)'}" for k in before if (before[k] or "") != (form[k] or "")]
    if changes:
        audit.record(db, "user.updated", f"Edited {user.username}: " + "; ".join(changes),
                     request=request, target=user.username, target_url=f"/admin/users/{user.id}/edit")
    return _users_page(request, db, notice=f"Saved changes to {user.name}.")


def _guard(db: Session, user: User, me: User, action: str) -> str | None:
    """Why an action that takes access away must not happen, or None."""
    if user.id == me.id:
        return f"You can't {action} your own account."
    if user.is_admin and user.is_active and not _other_active_admins(db, user):
        return f"You can't {action} the only active administrator. Make someone else an administrator first."
    return None


@router.post("/users/{user_id}/toggle", response_class=HTMLResponse)
async def toggle_user(user_id: int, request: Request, db: Session = Depends(get_db), me: User = Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    if user.is_active and (problem := _guard(db, user, me, "disable")):
        return _users_page(request, db, error=problem)
    user.is_active = not user.is_active
    user.session_epoch += 1            # signs them out now when disabling
    db.commit()
    audit.record(db, "user.enabled" if user.is_active else "user.disabled",
                 f"{'Enabled' if user.is_active else 'Disabled'} {user.username}",
                 request=request, target=user.username, target_url=f"/admin/users/{user.id}/edit")
    return _users_page(request, db, notice=f"{user.name} {'enabled' if user.is_active else 'disabled'}."
                       + ("" if user.is_active else " They are signed out and can't sign in."))


@router.post("/users/{user_id}/reset", response_class=HTMLResponse)
async def reset_user_password(user_id: int, request: Request, db: Session = Depends(get_db), me: User = Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    if user.id == me.id:
        return _users_page(request, db, error="To change your own password, use Change password in the menu.")
    password = generate_password()
    user.password_hash = hash_password(password)
    user.must_change_password = True
    user.session_epoch += 1
    db.commit()
    audit.record(db, "user.password_reset", f"Reset the password of {user.username} (temporary password issued)",
                 request=request, target=user.username, target_url=f"/admin/users/{user.id}/edit")
    return _users_page(request, db, notice=f"Password reset for {user.name}. Their other sessions are signed out.",
                       temp_password=password, temp_for=user)


@router.post("/users/{user_id}/delete", response_class=HTMLResponse)
async def delete_user(user_id: int, request: Request, db: Session = Depends(get_db), me: User = Depends(require_admin)):
    user = _get_user_or_404(db, user_id)
    if problem := _guard(db, user, me, "delete"):
        return _users_page(request, db, error=problem)
    name, username = user.name, user.username
    # Their requests and certificates stay in the ledger (and on the CRL if
    # revoked); they are only unlinked from the account.
    db.query(CertificateRequest).filter(CertificateRequest.user_id == user.id).update({"user_id": None})
    db.delete(user)
    db.commit()
    audit.record(db, "user.deleted", f"Deleted the account {username} ({name})", request=request, target=username)
    return _users_page(request, db, notice=f"Account for {name} deleted. Their certificates remain in the ledger.")


@router.post("/users/{user_id}/reset-2fa", response_class=HTMLResponse)
async def reset_user_2fa(user_id: int, request: Request, db: Session = Depends(get_db), me: User = Depends(require_admin)):
    """For someone who lost their phone and their recovery codes."""
    user = _get_user_or_404(db, user_id)
    if user.id == me.id:
        return _users_page(request, db, error="To change your own two-factor sign-in, use Two-factor sign-in in the menu.")
    if not user.has_2fa:
        return _users_page(request, db, error=f"{user.name} doesn't use two-factor sign-in.")
    user.totp_secret = user.totp_enabled_at = user.totp_last_step = user.recovery_codes = None
    user.session_epoch += 1
    db.commit()
    audit.record(db, "user.2fa_reset", f"Turned off two-factor sign-in for {user.username}",
                 request=request, target=user.username, target_url=f"/admin/users/{user.id}/edit")
    return _users_page(request, db, notice=f"Two-factor sign-in turned off for {user.name}. They sign in with their "
                       "password only until they set it up again, and their sessions are signed out.")


# --- Activity log (read-only) ---

_ACTIVITY_PER_PAGE = 50


def _activity_query(db: Session, category: str, q: str):
    query = db.query(AuditEvent)
    if category in audit.CATEGORIES:
        query = query.filter(AuditEvent.action.in_([a for a, (c, _l) in audit.ACTIONS.items() if c == category]))
    else:
        category = ""
    q = q.strip()[:100]
    if q:
        like = f"%{q}%"
        query = query.filter(AuditEvent.actor.ilike(like) | AuditEvent.target.ilike(like)
                             | AuditEvent.summary.ilike(like) | AuditEvent.ip.ilike(like))
    return query.order_by(AuditEvent.at.desc(), AuditEvent.id.desc()), category, q


@router.get("/activity.csv")
async def activity_csv(category: str = "", q: str = "", db: Session = Depends(get_db), _=Depends(require_admin)):
    query, _c, _q = _activity_query(db, category, q)
    return _csv_response("activity", ["When (UTC)", "Who", "Event", "Details", "Target", "IP address", "Action code"],
                         ([e.at, e.actor, audit.ACTIONS.get(e.action, ("", e.action))[1], e.summary, e.target, e.ip, e.action]
                          for e in query.yield_per(500)))


@router.get("/activity", response_class=HTMLResponse)
async def activity_log(request: Request, category: str = "", q: str = "", page: int = 1,
                       db: Session = Depends(get_db), _=Depends(require_admin)):
    query, category, q = _activity_query(db, category, q)
    total = query.count()
    total_pages = max(1, -(-total // _ACTIVITY_PER_PAGE))
    page = min(max(page, 1), total_pages)
    events = query.offset((page - 1) * _ACTIVITY_PER_PAGE).limit(_ACTIVITY_PER_PAGE).all()
    return templates.TemplateResponse("admin/activity.html", {
        "request": request, "events": events, "actions": audit.ACTIONS, "categories": audit.CATEGORIES,
        "category": category, "q": q, "page": page, "total": total, "total_pages": total_pages,
        "page_range": _page_range(page, total_pages), "per_page": _ACTIVITY_PER_PAGE,
        "today": datetime.datetime.now(datetime.timezone.utc).date(),
    })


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
    audit.record(db, "ca.backup_downloaded", "Downloaded an encrypted CA backup ("
                 + ", ".join(f"{n} {t.replace('_', ' ')}" for t, n in manifest["counts"].items()) + ")",
                 request=request, target_url="/admin/backup")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(content=blob, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="certledger-ca-backup-{stamp}.tar.gz.enc"',
        "Cache-Control": "no-store",
    })


# --- Email notifications (SMTP settings, test email, expiry reminders) ---

def _email_page(request: Request, db: Session, cfg: dict | None = None, error: str = "", notice: str = "",
                field: str = "", status_code: int = 200):
    cfg = cfg or mailer.load(db)
    return templates.TemplateResponse("admin/email.html", {
        "request": request, "cfg": cfg, "status": mailer.status(db), "error": error, "notice": notice, "field": field,
        "security_options": mailer.SECURITY, "has_password": bool(cfg.get("password_enc")),
        "password_unreadable": mailer.decrypt_password(cfg.get("password_enc", "")) is None,
        "ready": mailer.is_ready(cfg), "admin_fallback": mailer.admin_recipients(db, {**cfg, "admin_addresses": ""}),
    }, status_code=status_code)


@router.get("/email", response_class=HTMLResponse)
async def email_page(request: Request, notice: str = "", db: Session = Depends(get_db), _=Depends(require_admin)):
    messages = {"saved": "Email settings saved.", "cleared": "Saved. The SMTP password was removed."}
    return _email_page(request, db, notice=messages.get(notice, ""))


@router.post("/email")
async def email_save(request: Request, db: Session = Depends(get_db), admin=Depends(require_admin)):
    form = await request.form()
    old = mailer.load(db)
    get = lambda k: str(form.get(k, "")).strip()
    flag = lambda k: form.get(k) == "on"
    cfg = {**old,
           "enabled": flag("enabled"), "host": get("host"), "security": get("security"), "verify_tls": flag("verify_tls"),
           "username": get("username"), "from_address": get("from_address"), "from_name": get("from_name")[:100],
           "base_url": get("base_url").rstrip("/"), "admin_addresses": get("admin_addresses"),
           "notify_new_request": flag("notify_new_request"), "notify_signed": flag("notify_signed"),
           "notify_rejected": flag("notify_rejected"), "notify_revoked": flag("notify_revoked"),
           "notify_expiry": flag("notify_expiry"), "expiry_days": get("expiry_days"),
           "expiry_copy_admins": flag("expiry_copy_admins")}

    def fail(msg, field):
        return _email_page(request, db, cfg=cfg, error=msg, field=field, status_code=400)

    if cfg["host"] and not mailer.HOST_RE.fullmatch(cfg["host"]):
        return fail("Enter the mail server as a host name or IP address, without http:// or a port.", "host")
    try:
        cfg["port"] = int(get("port") or 0)
    except ValueError:
        cfg["port"] = 0
    if not 1 <= cfg["port"] <= 65535:
        return fail("Enter a port between 1 and 65535 (usually 587, 465 or 25).", "port")
    if cfg["security"] not in mailer.SECURITY:
        return fail("Choose a connection security option.", "security")
    if cfg["from_address"] and not mailer.EMAIL_RE.fullmatch(cfg["from_address"]):
        return fail("The sender address isn't a valid email address.", "from_address")
    if cfg["base_url"] and not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", cfg["base_url"]):
        return fail("The CertLedger address must start with https:// (e.g. https://certs.example.com).", "base_url")
    bad = mailer.bad_addresses(cfg["admin_addresses"])
    if bad:
        return fail(f"Not a valid email address: {', '.join(bad[:3])}", "admin_addresses")
    if cfg["notify_expiry"] and not mailer.expiry_days(cfg):
        return fail("Enter when to send expiry reminders as days before expiry, e.g. 30, 7.", "expiry_days")
    if cfg["notify_expiry"]:
        cfg["expiry_days"] = ", ".join(str(d) for d in mailer.expiry_days(cfg))
    if cfg["enabled"] and not (cfg["host"] and cfg["from_address"]):
        return fail("To turn on email, enter at least the mail server and the sender address.",
                    "host" if not cfg["host"] else "from_address")
    if cfg["username"] and cfg["security"] == "none" and form.get("password"):
        return fail("Don't send a password without encryption: choose STARTTLS or SSL/TLS.", "security")

    notice = "saved"
    if form.get("clear_password") == "on":
        cfg["password_enc"] = ""
        notice = "cleared"
    elif form.get("password"):
        cfg["password_enc"] = mailer.encrypt_password(str(form.get("password")))
    mailer.save(db, cfg)

    changed = [k for k in mailer.DEFAULTS if k != "password_enc" and old.get(k) != cfg.get(k)]
    if old.get("password_enc") != cfg.get("password_enc"):
        changed.append("password")
    if changed:
        state = "on" if cfg["enabled"] else "off"
        audit.record(db, "email.settings_changed", f"Changed email settings (email is {state}; changed: {', '.join(changed)})",
                     request=request, target_url="/admin/email")
    return RedirectResponse(f"/admin/email?notice={notice}", status_code=303)


@router.post("/email/test")
async def email_test(request: Request, to: str = Form(""), db: Session = Depends(get_db), admin=Depends(require_admin)):
    cfg = mailer.load(db)
    to = to.strip()
    if not (cfg["host"] and cfg["from_address"]):
        return _email_page(request, db, error="Save the mail server and sender address first.", status_code=400)
    if not mailer.EMAIL_RE.fullmatch(to):
        return _email_page(request, db, error="Enter a valid address to send the test email to.", field="test_to", status_code=400)
    who = getattr(admin, "username", "an administrator")
    try:
        await asyncio.to_thread(mailer.deliver, cfg, [mailer.test_message(cfg, to, who)])
    except Exception as exc:                  # noqa: BLE001 - shown to the admin
        error = mailer.describe_error(exc)
        mailer._record_status(db, False, error)
        audit.record(db, "email.failed", f"Test email to {to} failed: {error}", request=request, target_url="/admin/email")
        return _email_page(request, db, error=f"The test email wasn't sent. {error}", status_code=502)
    mailer._record_status(db, True)
    audit.record(db, "email.test_sent", f"Sent a test email to {to}", request=request, target_url="/admin/email")
    return _email_page(request, db, notice=f"Test email sent to {to}. If it doesn't arrive, check the spam folder and the mail server's logs."
                       + ("" if cfg["enabled"] else " Notifications are still off: tick “Send email notifications” and save."))


@router.post("/email/reminders")
async def email_reminders_now(request: Request, db: Session = Depends(get_db), _=Depends(require_admin)):
    cfg = mailer.load(db)
    if not (mailer.is_ready(cfg) and cfg["notify_expiry"]):
        return _email_page(request, db, error="Turn on email and expiry reminders first.", status_code=400)
    sent, error = await asyncio.to_thread(lambda: mailer.send_due_reminders(db))
    if sent:
        audit.record(db, "email.reminders_sent", f"Sent {sent} expiry reminder{'s' if sent != 1 else ''} (run by hand)",
                     request=request, target_url="/admin/email")
    if error:
        audit.record(db, "email.failed", f"Couldn't send expiry reminders: {error}", request=request, target_url="/admin/email")
        return _email_page(request, db, error=f"Sent {sent} reminder(s), then stopped: {error}", status_code=502)
    return _email_page(request, db, notice=f"Sent {sent} expiry reminder{'s' if sent != 1 else ''}." if sent else
                       "No reminders are due right now. Each certificate gets each reminder once.")
