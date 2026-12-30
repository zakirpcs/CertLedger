"""Email notifications over SMTP, configured from Authority → Email notifications.

Settings live in the app_settings table (not in CA backups). The SMTP password
is stored encrypted (AES-GCM, key derived from SECRET_KEY) and never shown
again. Messages are sent in a worker thread so pages don't wait for the mail
server; failures are recorded on the settings page and in the activity log.
"""
import asyncio
import base64
import datetime
import hashlib
import json
import logging
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from sqlalchemy.orm import Session

from .auth import SECRET_KEY
from .models import AppSetting, CertificateRequest, CertStatus, User

log = logging.getLogger("certledger.mail")

SECURITY = {"starttls": "STARTTLS", "ssl": "SSL/TLS", "none": "None"}
DEFAULTS = {
    "enabled": False, "host": "", "port": 587, "security": "starttls", "verify_tls": True,
    "username": "", "password_enc": "", "from_address": "", "from_name": "CertLedger", "base_url": "",
    "notify_new_request": True, "admin_addresses": "",
    "notify_signed": True, "notify_rejected": True, "notify_revoked": True,
    "notify_expiry": True, "expiry_days": "30, 7", "expiry_copy_admins": False,
}
EMAIL_RE = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")
HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]+\]")
TIMEOUT = 20


# --- Settings -----------------------------------------------------------------

def _row(db: Session, key: str) -> dict:
    row = db.get(AppSetting, key)
    try:
        return json.loads(row.value) if row else {}
    except ValueError:
        return {}


def _put(db: Session, key: str, data: dict) -> None:
    row = db.get(AppSetting, key)
    if row:
        row.value = json.dumps(data)
    else:
        db.add(AppSetting(key=key, value=json.dumps(data)))
    db.commit()


def load(db: Session) -> dict:
    return {**DEFAULTS, **_row(db, "email")}


def save(db: Session, cfg: dict) -> None:
    _put(db, "email", {k: cfg[k] for k in DEFAULTS if k in cfg})


def status(db: Session) -> dict:
    return _row(db, "email_status")


def _record_status(db: Session, ok: bool, error: str = "") -> None:
    st = status(db)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if ok:
        st.update(last_ok_at=now, last_error="", last_error_at="")  # failures stay in the activity log
    else:
        st.update(last_error=error[:500], last_error_at=now)
    _put(db, "email_status", st)


def is_ready(cfg: dict) -> bool:
    return bool(cfg["enabled"] and cfg["host"] and cfg["from_address"])


def parse_addresses(text: str) -> list[str]:
    return [a for a in re.split(r"[\s,;]+", text or "") if a]


def bad_addresses(text: str) -> list[str]:
    return [a for a in parse_addresses(text) if not EMAIL_RE.fullmatch(a)]


def expiry_days(cfg: dict) -> list[int]:
    days = sorted({int(d) for d in re.findall(r"\d+", str(cfg.get("expiry_days", ""))) if 0 < int(d) <= 365}, reverse=True)
    return days[:5]


# --- SMTP password at rest ------------------------------------------------------

def _key() -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"certledger smtp password").derive(SECRET_KEY.encode())


def encrypt_password(password: str) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(_key()).encrypt(nonce, password.encode(), None)).decode()


def decrypt_password(blob: str) -> str | None:
    """None if it can't be decrypted (e.g. SECRET_KEY changed): it must be entered again."""
    if not blob:
        return ""
    try:
        raw = base64.b64decode(blob)
        return AESGCM(_key()).decrypt(raw[:12], raw[12:], None).decode()
    except Exception:
        return None


# --- Building and sending -------------------------------------------------------

def _clean_header(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()[:200]


def _message(cfg: dict, to: list[str], subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr((_clean_header(cfg["from_name"]) or "CertLedger", cfg["from_address"]))
    msg["To"] = ", ".join(to)
    msg["Subject"] = _clean_header(subject)
    msg["Message-ID"] = make_msgid(domain=cfg["from_address"].split("@")[-1])
    msg["Auto-Submitted"] = "auto-generated"
    footer = "\n\n--\nSent by CertLedger" + (f" ({cfg['base_url']})" if cfg.get("base_url") else "") + \
             ". This is an automatic message; replies are not read."
    msg.set_content(body.strip() + footer)
    return msg


def deliver(cfg: dict, messages: list[EmailMessage]) -> None:
    """Send now (blocking). Raises on any failure."""
    password = decrypt_password(cfg.get("password_enc", ""))
    if password is None:
        raise RuntimeError("The saved SMTP password can't be read (SECRET_KEY changed?). Enter it again.")
    context = ssl.create_default_context()
    if not cfg.get("verify_tls", True):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    host, port = cfg["host"], int(cfg["port"])
    if cfg["security"] == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=TIMEOUT)
    try:
        server.ehlo()
        if cfg["security"] == "starttls":
            server.starttls(context=context)
            server.ehlo()
        if cfg.get("username"):
            server.login(cfg["username"], password)
        for msg in messages:
            server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            server.close()


def describe_error(exc: Exception) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "The mail server refused the username or password."
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return "The mail server doesn't support STARTTLS here. Try SSL/TLS or check the port."
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "The mail server refused the recipient address."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return "The mail server refused the sender (From) address."
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"The mail server's certificate isn't trusted ({exc.verify_message})."
    if isinstance(exc, (TimeoutError, OSError)) and not isinstance(exc, smtplib.SMTPException):
        return f"Couldn't connect to the mail server: {exc}"
    return f"{type(exc).__name__}: {exc}"


def _send_and_record(cfg: dict, messages: list[EmailMessage], what: str) -> bool:
    """Worker thread: send, then note the result (own DB session)."""
    from .database import SessionLocal
    from . import audit
    try:
        deliver(cfg, messages)
        ok, error = True, ""
    except Exception as exc:              # noqa: BLE001 - every failure is reported, none is fatal
        ok, error = False, describe_error(exc)
        log.warning("email failed (%s): %s", what, error)
    with SessionLocal() as db:
        _record_status(db, ok, error)
        if not ok:
            audit.record(db, "email.failed", f"Couldn't send {what}: {error}", actor_name="email", target_url="/admin/email")
    return ok


def send_later(cfg: dict, messages: list[EmailMessage], what: str) -> None:
    """From a request handler: send in the background."""
    if not messages:
        return
    try:
        asyncio.get_running_loop().run_in_executor(None, _send_and_record, cfg, messages, what)
    except RuntimeError:                  # no running loop (console, tests)
        _send_and_record(cfg, messages, what)


# --- Recipients and links -------------------------------------------------------

def admin_recipients(db: Session, cfg: dict) -> list[str]:
    listed = [a for a in parse_addresses(cfg.get("admin_addresses", "")) if EMAIL_RE.fullmatch(a)]
    if listed:
        return listed
    return sorted({u.email for u in db.query(User).filter(User.role == "admin", User.is_active.is_(True)) if u.email})


def requester_address(db: Session, cert: CertificateRequest) -> str | None:
    owner = db.get(User, cert.user_id) if cert.user_id else None
    for candidate in ((owner.email if owner and owner.is_active else None), cert.requester_email):
        if candidate and EMAIL_RE.fullmatch(candidate):
            return candidate
    return None


def _link(cfg: dict, path: str) -> str:
    base = (cfg.get("base_url") or "").rstrip("/")
    return f"{base}{path}" if base else path


def _date(dt) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "?"


# --- Notifications (called after the change is committed) ----------------------

def notify_new_request(db: Session, cert: CertificateRequest) -> None:
    cfg = load(db)
    if not (is_ready(cfg) and cfg["notify_new_request"]):
        return
    to = admin_recipients(db, cfg)
    if not to:
        return
    sans = ", ".join(json.loads(cert.sans_json or "[]")) or "none"
    body = f"""A new certificate request is waiting for review.

  Name:       {cert.common_name}
  Type:       {cert.cert_type}
  Requested:  {cert.validity_days} days
  Names:      {sans}
  From:       {cert.requester_name} <{cert.requester_email or 'no email'}>
  Purpose:    {(cert.purpose or '-')[:300]}

Review it: {_link(cfg, f'/admin/certificate/{cert.id}')}"""
    send_later(cfg, [_message(cfg, to, f"[CertLedger] New request: {cert.common_name}", body)], "a new-request notice")


def notify_decision(db: Session, cert: CertificateRequest, kind: str) -> None:
    """kind: signed, rejected or revoked."""
    cfg = load(db)
    if not (is_ready(cfg) and cfg.get(f"notify_{kind}")):
        return
    to = requester_address(db, cert)
    if not to:
        return
    link = _link(cfg, f"/status?id={cert.tracking_id}")
    if kind == "signed":
        subject = f"[CertLedger] Your certificate for {cert.common_name} is ready"
        body = f"""Your certificate request for {cert.common_name} was approved and signed.

  Serial:   {cert.serial_number}
  Valid to: {_date(cert.expires_at)}

Download the certificate, the full chain or a .p12 bundle: {link}
Install it together with the private key you created for this request."""
    elif kind == "rejected":
        subject = f"[CertLedger] Your request for {cert.common_name} was rejected"
        body = f"""Your certificate request for {cert.common_name} was rejected.

  Reason: {cert.admin_notes or 'none given'}

Details: {link}
You can make a new request after addressing the reason above."""
    else:
        subject = f"[CertLedger] Your certificate for {cert.common_name} was revoked"
        body = f"""Your certificate for {cert.common_name} (serial {cert.serial_number}) was revoked.

  Reason: {cert.revocation_reason or 'Unspecified'}

Servers that check the revocation list will now refuse it. If you still need a
certificate, request a new one (with a new key): {_link(cfg, '/generate')}
Details: {link}"""
    send_later(cfg, [_message(cfg, [to], subject, body)], f"a '{kind}' notice")


def test_message(cfg: dict, to: str, who: str) -> EmailMessage:
    return _message(cfg, [to], "[CertLedger] Test email", f"""This is a test email from CertLedger, sent by {who}.

If you can read this, email notifications are set up correctly:
  Server:   {cfg['host']}:{cfg['port']} ({cfg['security']})
  Sender:   {cfg['from_address']}""")


# --- Expiry reminders (run by a background loop, and on demand) -----------------

def _renewed(db: Session, cert: CertificateRequest) -> bool:
    q = db.query(CertificateRequest).filter(
        CertificateRequest.id != cert.id, CertificateRequest.status == CertStatus.ISSUED,
        CertificateRequest.common_name == cert.common_name, CertificateRequest.expires_at > cert.expires_at)
    q = q.filter(CertificateRequest.user_id == cert.user_id) if cert.user_id else \
        q.filter(CertificateRequest.requester_email == cert.requester_email)
    return db.query(q.exists()).scalar()


def send_due_reminders(db: Session) -> tuple[int, str]:
    """Send every reminder that is due now. (number sent, error or '')."""
    cfg = load(db)
    days = expiry_days(cfg)
    if not (is_ready(cfg) and cfg["notify_expiry"] and days):
        return 0, ""
    now = datetime.datetime.utcnow()
    due = db.query(CertificateRequest).filter(
        CertificateRequest.status == CertStatus.ISSUED, CertificateRequest.expires_at > now,
        CertificateRequest.expires_at <= now + datetime.timedelta(days=days[0])).all()
    admins = admin_recipients(db, cfg) if cfg["expiry_copy_admins"] else []
    sent = 0
    for cert in due:
        done = set(json.loads(cert.expiry_reminders_sent or "[]"))
        left = (cert.expires_at - now).total_seconds() / 86400
        crossed = [d for d in days if left <= d and d not in done]
        if not crossed:
            continue
        if _renewed(db, cert):
            cert.expiry_reminders_sent = json.dumps(sorted(done | set(days)))
            db.commit()
            continue
        to = requester_address(db, cert)
        recipients = ([to] if to else []) + [a for a in admins if a != to]
        if recipients:
            whole_days = max(0, int(left))
            body = f"""The certificate for {cert.common_name} expires in {whole_days} day{'s' if whole_days != 1 else ''}, on {_date(cert.expires_at)} (UTC).

  Serial: {cert.serial_number}
  Type:   {cert.cert_type}
  Owner:  {cert.requester_name}

Renew it before then: {_link(cfg, f'/status?id={cert.tracking_id}')}
If you sign in to CertLedger, press Renew there: a new request opens with the
same names. Otherwise, make a new request with the same names. Once the new
certificate is issued, install it with its new key."""
            try:
                deliver(cfg, [_message(cfg, recipients, f"[CertLedger] {cert.common_name} expires in {whole_days} days", body)])
            except Exception as exc:      # noqa: BLE001
                error = describe_error(exc)
                _record_status(db, False, error)
                return sent, error
            sent += 1
        cert.expiry_reminders_sent = json.dumps(sorted(done | set(crossed)))
        db.commit()
    if sent:
        _record_status(db, True)
    return sent, ""


REMINDER_INTERVAL = 3600


async def reminder_loop() -> None:
    """Hourly: send due expiry reminders. Started with the app (single worker)."""
    from .database import SessionLocal
    from . import audit
    await asyncio.sleep(60)
    while True:
        try:
            def run():
                with SessionLocal() as db:
                    sent, error = send_due_reminders(db)
                    if sent:
                        audit.record(db, "email.reminders_sent", f"Sent {sent} expiry reminder{'s' if sent != 1 else ''}",
                                     actor_name="email", target_url="/admin/email")
                    if error:
                        audit.record(db, "email.failed", f"Couldn't send expiry reminders: {error}",
                                     actor_name="email", target_url="/admin/email")
            await asyncio.to_thread(run)
        except Exception:                 # noqa: BLE001 - keep the loop alive
            log.exception("expiry reminder run failed")
        await asyncio.sleep(REMINDER_INTERVAL)
