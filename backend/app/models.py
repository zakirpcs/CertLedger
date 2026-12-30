from sqlalchemy import Column, Integer, String, Text, DateTime, Enum, Boolean, ForeignKey
from sqlalchemy.sql import func
import enum
from .database import Base


class CertStatus(str, enum.Enum):
    PENDING = "pending"
    ISSUED = "issued"
    REVOKED = "revoked"
    REJECTED = "rejected"


class User(Base):
    """A CertLedger account: a portal user or an administrator.

    Accounts are created by an administrator; there is no self sign-up. People
    sign in with their username or, if they have one, their email address.
    """
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    username = Column(String(64), unique=True, index=True, nullable=False)  # stored lower-case
    email = Column(String(255), unique=True, index=True)                    # optional; lower-case
    role = Column(String(20), nullable=False, default="user", server_default="user")  # "user" | "admin"
    department = Column(String(255))
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, server_default="true")
    # Set when the admin creates the account or resets the password.
    must_change_password = Column(Boolean, nullable=False, default=True, server_default="true")
    # Part of every session token: bumping it signs the user out everywhere.
    session_epoch = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime, server_default=func.now())
    last_login_at = Column(DateTime)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class CertificateRequest(Base):
    __tablename__ = "certificate_requests"

    id = Column(Integer, primary_key=True, index=True)
    tracking_id = Column(String(36), unique=True, index=True, nullable=False)

    # The portal account that owns this request (NULL for requests made before
    # accounts existed, or whose account was deleted).
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True)

    # Requester info
    requester_name = Column(String(255), nullable=False)
    requester_email = Column(String(255), nullable=False)
    requester_department = Column(String(255))
    purpose = Column(Text)

    # CSR data
    csr_pem = Column(Text, nullable=False)
    common_name = Column(String(255))
    subject_json = Column(Text)  # JSON of full subject
    sans_json = Column(Text)     # JSON array of SANs

    # Certificate data (populated after signing)
    certificate_pem = Column(Text)
    serial_number = Column(String(64))
    validity_days = Column(Integer, default=365)
    # server / client / both (see ca_ops.CERT_TYPES). Rows from before types
    # existed are "both": those certificates were issued for both uses.
    cert_type = Column(String(20), nullable=False, default="server", server_default="both")

    # Status & timestamps
    status = Column(String(20), default=CertStatus.PENDING)
    submitted_at = Column(DateTime, server_default=func.now())
    reviewed_at = Column(DateTime)
    issued_at = Column(DateTime)
    expires_at = Column(DateTime)
    revoked_at = Column(DateTime)

    # Admin notes
    admin_notes = Column(Text)
    revocation_reason = Column(String(255))
