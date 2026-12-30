import re
import os
import json
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CA_DIR = os.getenv("CA_DATA_DIR", "/ca-data")
CA_CERT_PATH = os.path.join(CA_DIR, "ca.crt")
CA_KEY_PATH = os.path.join(CA_DIR, "ca.key")
CA_SERIAL_PATH = os.path.join(CA_DIR, "serial")

# Where relying parties fetch the CRL, written into every certificate issued
# (CRL Distribution Points). Plain http:// is normal for CRLs: the list is
# signed by the CA, and Windows won't fetch one over an untrusted HTTPS.
# Unset: certificates carry no CRL address.
CRL_URL = os.getenv("CRL_URL", "").strip()

# What a certificate may be used for. "both" is for services that accept mTLS
# connections and also make them (and is what CertLedger issued before types).
CERT_TYPES = {
    "server": {"label": "Server", "eku": [ExtendedKeyUsageOID.SERVER_AUTH],
               "desc": "TLS server: websites, APIs and services that clients connect to"},
    "client": {"label": "Client", "eku": [ExtendedKeyUsageOID.CLIENT_AUTH],
               "desc": "mTLS client: a person, device or service proving who it is to a server"},
    "both":   {"label": "Server + Client", "eku": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
               "desc": "A service that accepts mTLS connections and also makes them"},
}
DEFAULT_CERT_TYPE = "server"


def check_cert_type(cert_type: str, sans: list) -> str:
    """The type, if valid for these SANs; raises ValueError otherwise."""
    cert_type = (cert_type or DEFAULT_CERT_TYPE).strip().lower()
    if cert_type not in CERT_TYPES:
        raise ValueError(f"Unknown certificate type '{cert_type}'")
    if cert_type in ("server", "both") and not any(s.startswith(("DNS:", "IP:")) for s in sans):
        raise ValueError("A server certificate needs at least one DNS name or IP address "
                         "(Subject Alternative Name): clients check the address they connect to against it")
    return cert_type


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def ca_exists() -> bool:
    return os.path.exists(CA_CERT_PATH) and os.path.exists(CA_KEY_PATH)


def init_ca(common_name: str, org: str, country: str, validity_days: int = 3650) -> None:
    os.makedirs(CA_DIR, exist_ok=True)

    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country[:2].upper()),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False,
            encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(key, hashes.SHA256())
    )

    with open(CA_KEY_PATH, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    os.chmod(CA_KEY_PATH, 0o600)

    with open(CA_CERT_PATH, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    with open(CA_SERIAL_PATH, "w") as f:
        f.write("1000")


# Loading the 4096-bit CA key takes ~0.45 s (the library validates it), so it
# is loaded once and reused until the key or certificate file changes.
_ca_cache: dict = {"stamp": None, "pair": None}


def _ca_stamp():
    return tuple((os.stat(p).st_mtime_ns, os.stat(p).st_size) for p in (CA_KEY_PATH, CA_CERT_PATH))


def load_ca():
    stamp = _ca_stamp()
    if _ca_cache["stamp"] != stamp:
        with open(CA_KEY_PATH, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        with open(CA_CERT_PATH, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        _ca_cache.update(stamp=stamp, pair=(key, cert))
    return _ca_cache["pair"]


def _next_serial() -> int:
    with open(CA_SERIAL_PATH, "r") as f:
        serial = int(f.read().strip())
    with open(CA_SERIAL_PATH, "w") as f:
        f.write(str(serial + 1))
    return serial


def parse_csr(csr_pem: str) -> dict:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except Exception as e:
        raise ValueError(f"Invalid CSR: {e}")

    if not csr.is_signature_valid:
        raise ValueError("CSR signature is invalid")

    subject = {}
    attr_map = {
        "commonName": "Common Name",
        "organizationName": "Organization",
        "organizationalUnitName": "Org Unit",
        "countryName": "Country",
        "stateOrProvinceName": "State",
        "localityName": "Locality",
        "emailAddress": "Email",
    }
    for attr in csr.subject:
        raw = attr.oid._name
        subject[raw] = attr.value

    sans = []
    try:
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in san_ext.value:
            if isinstance(name, x509.DNSName):
                sans.append(f"DNS:{name.value}")
            elif isinstance(name, x509.IPAddress):
                sans.append(f"IP:{name.value}")
            elif isinstance(name, x509.RFC822Name):
                sans.append(f"email:{name.value}")
            elif isinstance(name, x509.UniformResourceIdentifier):
                sans.append(f"URI:{name.value}")
    except x509.ExtensionNotFound:
        pass

    return {
        "subject": subject,
        "common_name": subject.get("commonName", ""),
        "sans": sans,
        "subject_label_map": attr_map,
    }


def sign_csr(csr_pem: str, validity_days: int = 365, cert_type: str = "both") -> tuple:
    ca_key, ca_cert = load_ca()
    csr = x509.load_pem_x509_csr(csr_pem.encode())

    if not csr.is_signature_valid:
        raise ValueError("CSR signature is invalid")
    cert_type = check_cert_type(cert_type, parse_csr(csr_pem)["sans"])
    server = ExtendedKeyUsageOID.SERVER_AUTH in CERT_TYPES[cert_type]["eku"]

    serial = _next_serial()
    now = _utcnow()
    not_after = now + datetime.timedelta(days=validity_days)

    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(x509.KeyUsage(
            # A client only signs the handshake; RSA key exchange (TLS 1.2) needs
            # key encipherment on the server side.
            digital_signature=True, key_encipherment=server, content_commitment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage(CERT_TYPES[cert_type]["eku"]), critical=False)
    )
    if CRL_URL:
        builder = builder.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(CRL_URL)],
            relative_name=None, reasons=None, crl_issuer=None)]), critical=False)

    try:
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        builder = builder.add_extension(san_ext.value, critical=False)
    except x509.ExtensionNotFound:
        pass

    cert = builder.sign(ca_key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return cert_pem, serial, now, not_after


def get_ca_info() -> dict | None:
    if not ca_exists():
        return None
    # Only the certificate is needed here, not the private key.
    with open(CA_CERT_PATH, "rb") as f:
        ca_pem = f.read().decode()
    ca_cert = x509.load_pem_x509_certificate(ca_pem.encode())

    subject = {}
    for attr in ca_cert.subject:
        subject[attr.oid._name] = attr.value

    return {
        "subject": subject,
        "common_name": subject.get("commonName", ""),
        "org": subject.get("organizationName", ""),
        "country": subject.get("countryName", ""),
        "serial": hex(ca_cert.serial_number),
        "not_before": ca_cert.not_valid_before_utc,
        "not_after": ca_cert.not_valid_after_utc,
        "pem": ca_pem,
        "sha256": ca_cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "key": _key_description(ca_cert.public_key()),
    }


def _key_description(key) -> str:
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}-bit"
    size = getattr(key, "key_size", None) or getattr(getattr(key, "curve", None), "key_size", None)
    return f"{type(key).__name__.replace('PublicKey', '').lstrip('_')} {size}-bit" if size else type(key).__name__


def generate_crl(revoked_entries: list, der: bool = False) -> bytes:
    ca_key, ca_cert = load_ca()
    now = _utcnow()

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=7))
    )

    for entry in revoked_entries:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(entry["serial"], 16) if isinstance(entry["serial"], str) and entry["serial"].startswith("0x") else int(entry["serial"]))
            .revocation_date(entry["revoked_at"])
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)

    builder = (builder
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
               # Increases with every CRL made, so relying parties can tell newer from older.
               .add_extension(x509.CRLNumber(int(now.timestamp())), critical=False))
    crl = builder.sign(ca_key, hashes.SHA256())
    return crl.public_bytes(serialization.Encoding.DER if der else serialization.Encoding.PEM)


def certificate_file(cert_req, fmt: str = "crt") -> tuple[str, str]:
    """The issued certificate as a download: (content, filename).

    fmt "chain" appends the CA certificate (what servers send so clients can
    build the chain). The common name comes from the CSR, so the filename is
    limited to a safe character set to prevent header injection.
    """
    base = cert_req.common_name or cert_req.tracking_id
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._") or cert_req.tracking_id
    if fmt == "chain":
        with open(CA_CERT_PATH) as f:
            return cert_req.certificate_pem.rstrip() + "\n" + f.read(), f"{safe}.fullchain.pem"
    return cert_req.certificate_pem, f"{safe}.crt"

