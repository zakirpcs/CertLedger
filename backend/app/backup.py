"""Encrypted CA backups: the CA key, certificate and serial counter plus the
ledger (certificate records and portal accounts), in one file.

The file is a .tar.gz encrypted in OpenSSL's own format, so it can be opened
without CertLedger:

    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \\
        -in certledger-ca-backup-….tar.gz.enc | tar xzv

Inside: manifest.json (what, when, checksums), ca/ca.crt, ca/ca.key,
ca/serial and database.json. The passphrase is never stored anywhere.
"""
import datetime
import hashlib
import io
import json
import os
import re
import tarfile
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from sqlalchemy import DateTime, func, text
from sqlalchemy.orm import Session

from .ca_ops import CA_DIR, CA_CERT_PATH, CA_KEY_PATH, CA_SERIAL_PATH, ca_exists
from .auth import USERNAME_RE
from .models import AuditEvent, CertificateRequest, User

FORMAT = "certledger-backup/1"
PBKDF2_ITERATIONS = 600_000
MIN_PASSPHRASE = 12
STATE_PATH = os.path.join(CA_DIR, "backup-state.json")
# Parents before children (certificate_requests.user_id, audit_events.actor_id → users.id).
TABLES = (User, CertificateRequest, AuditEvent)
_CA_FILES = {"ca/ca.crt": CA_CERT_PATH, "ca/ca.key": CA_KEY_PATH, "ca/serial": CA_SERIAL_PATH}
_MAX_MEMBER = 256 * 1024 * 1024
_MAGIC = b"Salted__"


class BackupError(ValueError):
    pass


# --- Encryption (byte-compatible with `openssl enc -aes-256-cbc -pbkdf2 -iter N -md sha256`) ---

def _key_iv(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt, iterations=PBKDF2_ITERATIONS)
    material = kdf.derive(passphrase.encode())
    return material[:32], material[32:]


def encrypt(data: bytes, passphrase: str) -> bytes:
    salt = os.urandom(8)
    key, iv = _key_iv(passphrase, salt)
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return _MAGIC + salt + enc.update(padder.update(data) + padder.finalize()) + enc.finalize()


def decrypt(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < 32 or not blob.startswith(_MAGIC) or (len(blob) - 16) % 16:
        raise BackupError("This is not a CertLedger backup file (or it is damaged).")
    key, iv = _key_iv(passphrase, blob[8:16])
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    try:
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(dec.update(blob[16:]) + dec.finalize()) + unpadder.finalize()
    except ValueError:
        raise BackupError("Wrong passphrase, or the file is damaged.") from None


# --- Export ---

def _plain(value):
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    return value


def _export_table(db: Session, model) -> list[dict]:
    columns = [c.name for c in model.__table__.columns]
    rows = db.execute(model.__table__.select().order_by(model.__table__.c.id)).mappings().all()
    return [{c: _plain(row[c]) for c in columns} for row in rows]


def build_backup(db: Session) -> tuple[bytes, dict]:
    """The (unencrypted) .tar.gz and its manifest."""
    if not ca_exists():
        raise BackupError("There is no CA to back up yet.")
    files = {}
    for name, path in _CA_FILES.items():
        with open(path, "rb") as f:
            files[name] = f.read()
    data = {model.__tablename__: _export_table(db, model) for model in TABLES}
    files["database.json"] = json.dumps(data, indent=1).encode()

    cert = x509.load_pem_x509_certificate(files["ca/ca.crt"])
    manifest = {
        "format": FORMAT,
        "app": "CertLedger",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "ca_subject": cert.subject.rfc4514_string(),
        "ca_fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "ca_not_after": cert.not_valid_after_utc.isoformat(),
        "counts": {table: len(rows) for table, rows in data.items()},
        "sha256": {name: hashlib.sha256(content).hexdigest() for name, content in files.items()},
    }
    files = {"manifest.json": json.dumps(manifest, indent=1).encode(), **files}

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        stamp = int(datetime.datetime.now().timestamp())
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(content), stamp
            info.mode = 0o600 if name == "ca/ca.key" else 0o644
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue(), manifest


def record_backup(manifest: dict) -> None:
    state = {"last_backup_at": manifest["created_at"], "ca_fingerprint_sha256": manifest["ca_fingerprint_sha256"],
             "counts": manifest["counts"]}
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_PATH)


def backup_status(db: Session) -> dict:
    """When the last backup was taken, and how many certificates were issued
    or revoked since (those would be lost, or un-revoked, by a restore)."""
    try:
        with open(STATE_PATH) as f:
            state = json.load(f)
        last = datetime.datetime.fromisoformat(state["last_backup_at"])
    except (OSError, ValueError, KeyError):
        return {"last_backup_at": None, "changes_since": None}
    naive = last.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    changes = db.query(func.count(CertificateRequest.id)).filter(
        (CertificateRequest.issued_at > naive) | (CertificateRequest.revoked_at > naive)).scalar()
    return {"last_backup_at": last, "changes_since": changes}


# --- Read and restore ---

def read_backup(blob: bytes, passphrase: str) -> dict:
    raw = decrypt(blob, passphrase)
    try:
        tar = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError):
        raise BackupError("Wrong passphrase, or the file is damaged.") from None
    wanted = {"manifest.json", "database.json", *_CA_FILES}
    files = {}
    try:
        with tar:
            for member in tar.getmembers():
                # Read only the expected regular files, by name: never extract paths.
                if member.name in wanted and member.isfile() and member.size <= _MAX_MEMBER:
                    files[member.name] = tar.extractfile(member).read()
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        # A damaged file can still decrypt (CBC has no integrity check): the gzip
        # stream then fails part-way, e.g. with a CRC error.
        raise BackupError("Wrong passphrase, or the file is damaged.") from None
    missing = wanted - files.keys()
    if missing:
        raise BackupError("The backup is incomplete (missing " + ", ".join(sorted(missing)) + ").")
    try:
        manifest = json.loads(files["manifest.json"])
        if not isinstance(manifest, dict):
            raise ValueError
    except ValueError:
        raise BackupError("The backup's manifest can't be read: the file is damaged.") from None
    if manifest.get("format") != FORMAT:
        raise BackupError(f"Unsupported backup format {manifest.get('format')!r}.")
    for name, digest in manifest.get("sha256", {}).items():
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise BackupError(f"Checksum mismatch for {name}: the backup is damaged.")

    try:
        key = serialization.load_pem_private_key(files["ca/ca.key"], password=None)
        cert = x509.load_pem_x509_certificate(files["ca/ca.crt"])
    except ValueError:
        raise BackupError("The CA key or certificate in the backup can't be read.") from None
    pub = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*pub) != cert.public_key().public_bytes(*pub):
        raise BackupError("The CA key in the backup doesn't match its certificate.")
    try:
        data = json.loads(files["database.json"])
    except ValueError:
        raise BackupError("The backup's records can't be read: the file is damaged.") from None
    return {"manifest": manifest, "files": files, "data": data}


def _import_rows(model, rows: list[dict]) -> list[dict]:
    columns = {c.name: c for c in model.__table__.columns}
    out = []
    for row in rows:
        clean = {}
        for name, value in row.items():
            column = columns.get(name)
            if column is None:
                continue                      # a column this version doesn't have
            if isinstance(column.type, DateTime) and isinstance(value, str):
                value = datetime.datetime.fromisoformat(value)
            clean[name] = value
        out.append(clean)
    return out


def _username_from(row: dict, taken: set[str]) -> str:
    """Backups made before usernames existed: derive one from the email."""
    base = re.sub(r"[^a-z0-9._-]", "", (row.get("email") or "").split("@")[0].lower())[:50] or "user"
    name = base if USERNAME_RE.fullmatch(base) and base != "admin" else f"{base}{row.get('id', '')}"
    while name in taken:
        name = f"{name}-{len(taken)}"
    return name


def restore(db: Session, backup: dict) -> dict:
    """Restore into a new CertLedger: no CA, no certificates, and no accounts
    except the administrator(s) a new installation starts with. Never overwrites.

    The backup's accounts replace those starting administrators. If the backup
    has no active administrator (older backups), the starting administrators
    are kept, so someone can still sign in to manage the CA.
    """
    if ca_exists():
        raise BackupError("This CertLedger already has a CA. Restore only works on a new installation.")
    if db.query(func.count(CertificateRequest.id)).scalar():
        raise BackupError("This CertLedger already has certificate records. Restore only works on a new installation.")
    if db.query(func.count(User.id)).filter(User.role != "admin").scalar():
        raise BackupError("This CertLedger already has user accounts. Restore only works on a new installation.")
    starting_admins = [{c.name: getattr(u, c.name) for c in User.__table__.columns if c.name != "id"}
                       for u in db.query(User).all()]

    users = _import_rows(User, backup["data"].get("users", []))
    taken = {u["username"] for u in users if u.get("username")}
    for row in users:
        if not row.get("username"):
            row["username"] = _username_from(row, taken)
            taken.add(row["username"])
        row.setdefault("role", "user")
    keep_starting_admins = not any(u["role"] == "admin" and u.get("is_active", True) for u in users)
    for admin in starting_admins if keep_starting_admins else []:
        while admin["username"] in taken:
            admin["username"] = f"{admin['username']}-restored"
        taken.add(admin["username"])
        if admin.get("email") in {u.get("email") for u in users}:
            admin["email"] = None

    # CA files go to temporary names first and are renamed only once the
    # database is restored, so a failure leaves no half-restored CA behind.
    os.makedirs(CA_DIR, exist_ok=True)
    temps = []
    try:
        for name, path in _CA_FILES.items():
            tmp = path + ".restore"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if name == "ca/ca.key" else 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(backup["files"][name])
            temps.append((tmp, path))

        db.query(User).delete()
        for model in TABLES:
            rows = users if model is User else _import_rows(model, backup["data"].get(model.__tablename__, []))
            if model is AuditEvent:
                # This installation's own few events (its first sign-ins) stay;
                # the backup's events get new ids after them. The log is shown by time.
                for row in rows:
                    row.pop("id", None)
            if rows:
                db.execute(model.__table__.insert(), rows)
            table = model.__tablename__
            # Continue numbering after the restored ids.
            db.execute(text(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                            f"COALESCE((SELECT MAX(id) FROM {table}), 0) + 1, false)"))
            if model is User and keep_starting_admins:
                for admin in starting_admins:
                    db.add(User(**admin))
                db.flush()
        db.commit()
    except Exception:
        db.rollback()
        for tmp, _ in temps:
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise
    for tmp, path in temps:
        os.replace(tmp, path)
    return backup["manifest"]
