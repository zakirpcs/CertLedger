"""The activity log: who did what, when, from where.

record() is called after an action has been committed. Events are never
edited or deleted by the app; they are included in CA backups.
"""
from fastapi import Request
from sqlalchemy.orm import Session

from .models import AuditEvent, User

# action → (category, label) for the Activity log page
ACTIONS = {
    "auth.sign_in":            ("sign-in", "Signed in"),
    "auth.sign_in_failed":     ("sign-in", "Sign-in failed"),
    "auth.sign_in_blocked":    ("sign-in", "Sign-in blocked"),
    "auth.sign_out":           ("sign-in", "Signed out"),
    "auth.password_changed":   ("sign-in", "Changed password"),
    "auth.2fa_failed":         ("sign-in", "Two-factor code wrong"),
    "mfa.enabled":             ("sign-in", "Turned on two-factor"),
    "mfa.disabled":            ("sign-in", "Turned off two-factor"),
    "mfa.recovery_used":       ("sign-in", "Used a recovery code"),
    "mfa.recovery_regenerated": ("sign-in", "New recovery codes"),
    "certificate.requested":   ("certificates", "Requested"),
    "certificate.signed":      ("certificates", "Signed"),
    "certificate.rejected":    ("certificates", "Rejected"),
    "certificate.revoked":     ("certificates", "Revoked"),
    "certificate.deleted":     ("certificates", "Deleted record"),
    "certificate.issued":      ("certificates", "Issued directly"),
    "user.created":            ("users", "Created account"),
    "user.updated":            ("users", "Edited account"),
    "user.disabled":           ("users", "Disabled account"),
    "user.enabled":            ("users", "Enabled account"),
    "user.password_reset":     ("users", "Reset password"),
    "user.2fa_reset":          ("users", "Reset two-factor"),
    "user.deleted":            ("users", "Deleted account"),
    "ca.created":              ("ca", "Created the CA"),
    "ca.backup_downloaded":    ("ca", "Downloaded a backup"),
    "ca.restored":             ("ca", "Restored from backup"),
    "email.settings_changed":  ("email", "Changed email settings"),
    "email.test_sent":         ("email", "Sent a test email"),
    "email.reminders_sent":    ("email", "Sent expiry reminders"),
    "email.failed":            ("email", "Email failed"),
    "console.password_reset":  ("users", "Reset password (server console)"),
    "console.2fa_reset":       ("users", "Reset two-factor (server console)"),
}
CATEGORIES = {"certificates": "Certificates", "users": "Users", "sign-in": "Sign-in", "ca": "CA", "email": "Email"}


def client_ip(request: Request) -> str:
    # nginx sets X-Real-IP to the address it received the connection from
    # ($remote_addr). X-Forwarded-For can't be used: its first entry is
    # whatever the client chose to send.
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return request.client.host if request.client else "unknown"


def record(db: Session, action: str, summary: str, *, request: Request | None = None, actor: User | None = None,
           actor_name: str | None = None, target: str | None = None, target_url: str | None = None) -> None:
    """Add one event and commit. actor defaults to the signed-in account."""
    if actor is None and actor_name is None and request is not None:
        actor = getattr(request.state, "user", None)
    db.add(AuditEvent(
        actor_id=actor.id if actor else None,
        actor=(actor.username if actor else actor_name)[:64] if (actor or actor_name) else None,
        ip=client_ip(request)[:64] if request is not None else None,
        action=action, target=(target or "")[:255] or None, target_url=target_url, summary=summary[:2000],
    ))
    db.commit()
