"""One-click renewal: the values a new request needs to replace an issued certificate.

Renewing always makes a new key (in the browser, as for any request); only the
names, type, organisation fields and validity are carried over.
"""
import json

from .models import CertificateRequest, CertStatus

VALIDITY_CHOICES = (90, 180, 365, 730)
SUBJECT_FIELDS = {"organizationName": "org", "organizationalUnitName": "ou", "countryName": "country",
                  "stateOrProvinceName": "state", "localityName": "city", "emailAddress": "email"}


def can_renew(cert: CertificateRequest | None) -> bool:
    return bool(cert and cert.status == CertStatus.ISSUED and cert.certificate_pem)


def prefill(cert: CertificateRequest) -> dict:
    subject = json.loads(cert.subject_json or "{}")
    days = cert.validity_days or 365
    data = {
        "id": cert.id, "tracking_id": cert.tracking_id, "serial": cert.serial_number,
        "cn": cert.common_name or "", "cert_type": cert.cert_type or "both",
        "sans": json.loads(cert.sans_json or "[]"),
        "validity": min(VALIDITY_CHOICES, key=lambda c: abs(c - days)),
        "expires": cert.expires_at.strftime("%Y-%m-%d") if cert.expires_at else "",
        "user_id": cert.user_id, "requester_name": cert.requester_name or "",
        "requester_email": cert.requester_email or "", "department": cert.requester_department or "",
    }
    data["purpose"] = f"Renewal of {data['cn']} (serial {cert.serial_number}, expires {data['expires']})"
    for oid_name, key in SUBJECT_FIELDS.items():
        data[key] = subject.get(oid_name, "")
    return data
