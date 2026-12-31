import os, re, subprocess, sys, pathlib, tarfile, io, json, hashlib, time, gzip, urllib3
import requests
urllib3.disable_warnings()
B = "https://127.0.0.1:18443"
D = pathlib.Path(sys.argv[1]); W = D / "bk"; W.mkdir(exist_ok=True)
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
ENV = {**os.environ, "BACKEND_TAG": "test-new"}
PASS = "correct horse battery staple"
results = []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail else ""))


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, env=ENV, **kw)


def db(sql):
    return sh(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql]).stdout.strip()


def fresh_stack():
    sh(COMPOSE + ["down", "-v"]); r = sh(COMPOSE + ["up", "-d", "--wait"]); assert r.returncode == 0, r.stderr[-500:]


def admin():
    s = requests.Session(); s.verify = False
    r = s.post(B + "/login", data={"login": "admin", "password": "TestAdmin-Pass-1234"}, allow_redirects=False); assert r.status_code == 302
    return s


def csr(name, cn, san=None):
    a = ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"), "-out", str(W / f"{name}.csr"), "-subj", f"/CN={cn}"]
    if san: a += ["-addext", f"subjectAltName={san}"]
    subprocess.run(a, capture_output=True, check=True); return (W / f"{name}.csr").read_text()


def issue(s, name, cn, typ="client", san=None, user_id=None):
    r = s.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr(name, cn, san), "cert_type": typ, "user_id": user_id,
               "requester_name": "Ops", "requester_email": "ops@example.test", "validity_days": 365})
    assert r.status_code == 200, r.text; return r.json()


def crl_serials():
    out = subprocess.run(["openssl", "crl", "-inform", "DER", "-noout", "-text"], input=requests.get("http://127.0.0.1:18088/crl.der").content,
                         capture_output=True).stdout.decode()
    return sorted(re.findall(r"Serial Number: ([0-9A-F]+)", out))


# ── 1. A CertLedger with data ──
fresh_stack()
a = admin()
a.post(B + "/admin/setup", data={"ca_cn": "Backup Test Root CA", "ca_org": "Test", "ca_country": "BD", "validity_days": 3650})
r = a.post(B + "/admin/users", data={"name": "Alice Able", "username": "alice", "email": "alice@example.test", "password_mode": "set", "password": "alice-initial-pass", "confirm_password": "alice-initial-pass"})
alice = requests.Session(); alice.verify = False
alice.post(B + "/login", data={"login": "alice@example.test", "password": "alice-initial-pass"})
alice.post(B + "/account/password", data={"current_password": "alice-initial-pass", "new_password": "alice-own-password", "confirm_password": "alice-own-password"})
alice_id = int(db("select id from users where email='alice@example.test'"))
c1 = issue(a, "srv", "web.example.test", "server", "DNS:web.example.test")
c2 = issue(a, "lap", "alice-laptop", user_id=alice_id)
c3 = issue(a, "old", "old-device")
a.post(B + f"/admin/certificate/{c3['id']}/revoke", data={"revocation_reason": "Key Compromise", "admin_notes": ""})
r = alice.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr("pend", "alice-pending"))}, data={"cert_type": "client"})
check("source CertLedger populated", r.status_code == 200 and db("select count(*) from certificate_requests") == "4" and db("select count(*) from users") == "2")
dash = a.get(B + "/admin/dashboard").text
check("dashboard warns: never backed up", "never been backed up" in dash)

before = {
    "ca": requests.get(B + "/ca.crt", verify=False).text,
    "rows": db("select id, tracking_id, status, cert_type, serial_number, coalesce(user_id::text,''), requester_email, issued_at, revoked_at from certificate_requests order by id"),
    "users": db("select id, username, email, role, password_hash, must_change_password, is_active from users order by id"),
    "serial": sh(COMPOSE + ["exec", "-T", "backend", "cat", "/ca-data/serial"]).stdout.strip(),
    "crl": crl_serials(),
}
print("source: CRL serials", before["crl"], "next serial", before["serial"])

# ── 2. Backup page and download ──
check("backup page loads", a.get(B + "/admin/backup").status_code == 200)
r = a.post(B + "/admin/backup", data={"passphrase": "short", "confirm_passphrase": "short"})
check("short passphrase refused", r.status_code == 400 and "at least 12" in r.text)
r = a.post(B + "/admin/backup", data={"passphrase": PASS, "confirm_passphrase": PASS + "x"})
check("mismatched passphrases refused", r.status_code == 400 and "don't match" in r.text)
t = time.time(); r = a.post(B + "/admin/backup", data={"passphrase": PASS, "confirm_passphrase": PASS})
cd = r.headers.get("content-disposition", "")
check("backup downloads", r.status_code == 200 and re.search(r'certledger-ca-backup-\d{8}-\d{4}\.tar\.gz\.enc', cd) and r.headers.get("cache-control") == "no-store",
      f"{len(r.content)} bytes in {time.time()-t:.1f}s, {cd}")
blob = r.content; (W / "backup.tar.gz.enc").write_bytes(blob)
check("file is encrypted (no PEM or JSON visible)", b"PRIVATE KEY" not in blob and b"alice" not in blob and blob.startswith(b"Salted__"))
check("dashboard: backup up to date", "never been backed up" not in a.get(B + "/admin/dashboard").text and "Backup up to date" in a.get(B + "/admin/backup").text)
issue(a, "after", "after-backup")
check("dashboard: 1 change since backup", "1 certificate was issued or revoked" in a.get(B + "/admin/dashboard").text)

# ── 3. Opens with plain OpenSSL, as documented ──
p = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256", "-in", str(W / "backup.tar.gz.enc"),
                    "-pass", f"pass:{PASS}"], capture_output=True)
check("openssl decrypts it", p.returncode == 0, p.stderr.decode()[:100])
tar = tarfile.open(fileobj=io.BytesIO(p.stdout), mode="r:gz")
names = {m.name: m for m in tar.getmembers()}
check("archive contents", set(names) == {"manifest.json", "ca/ca.crt", "ca/ca.key", "ca/serial", "database.json"}, sorted(names))
check("key stored with mode 600 in the archive", names["ca/ca.key"].mode == 0o600)
man = json.loads(tar.extractfile("manifest.json").read())
check("manifest checksums match", all(hashlib.sha256(tar.extractfile(n).read()).hexdigest() == h for n, h in man["sha256"].items()) and man["counts"]["users"] == 2, man["counts"])
p = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256", "-in", str(W / "backup.tar.gz.enc"),
                    "-pass", "pass:wrong passphrase"], capture_output=True)
# CBC has no integrity check: about 1 time in 256 a wrong passphrase still "decrypts" (valid padding) to garbage.
check("wrong passphrase fails in openssl", p.returncode != 0 or not p.stdout.startswith(b"\x1f\x8b"))
check("restore refused on a CertLedger that has a CA",
      a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", blob)}, data={"passphrase": PASS}, allow_redirects=False).headers.get("location") == "/admin/dashboard")

# ── 4. Lose everything; restore into a brand-new install ──
fresh_stack()
a = admin()
setup = a.get(B + "/admin/setup").text
check("new install offers restore", "Restore from a backup" in setup or "restore from a backup" in setup)
r = a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", blob)}, data={"passphrase": "not the passphrase"})
check("wrong passphrase: clear error, nothing restored", r.status_code == 400 and "Wrong passphrase" in r.text and db("select count(*) from users") == "1")
bad = bytearray(blob); bad[len(bad) // 2] ^= 0xFF
r = a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", bytes(bad))}, data={"passphrase": PASS})
check("damaged file: refused", r.status_code == 400 and ("damaged" in r.text), re.search(r"bi-exclamation-triangle-fill me-2\"[^>]*></i>([^<]+)", r.text).group(1) if r.status_code == 400 else r.status_code)
# A damaged file can still decrypt (CBC has no integrity check); then the gzip stream fails part-way (CRC error).
raw = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256", "-in", str(W / "backup.tar.gz.enc"),
                      "-pass", f"pass:{PASS}"], capture_output=True).stdout
def _gzip_fails(data):
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                if m.isfile():
                    t.extractfile(m).read()
    except gzip.BadGzipFile:
        return True
    except Exception:
        return False
    return False
crc_bad = None
for i in range(len(raw) // 3, len(raw) - 8):
    x = bytearray(raw); x[i] ^= 1
    if _gzip_fails(bytes(x)):
        crc_bad = bytes(x)
        break
if crc_bad:
    enc = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "600000", "-md", "sha256", "-pass", f"pass:{PASS}"],
                         input=crc_bad, capture_output=True).stdout
    r = a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", enc)}, data={"passphrase": PASS})
    check("decrypts but gzip CRC fails: refused cleanly", r.status_code == 400 and "damaged" in r.text, r.status_code)
else:
    check("could build a CRC-damaged backup for the test", False)
r = a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", b"hello world, not a backup")}, data={"passphrase": PASS})
check("random file: refused", r.status_code == 400 and "not a CertLedger backup" in r.text)
r = a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", blob)}, data={"passphrase": PASS}, allow_redirects=False)
check("restore succeeds", r.status_code == 302 and r.headers.get("location") == "/login?notice=restored", r.headers.get("location"))
check("restored notice on login page", "backup was restored" in a.get(B + r.headers["location"]).text)
a = admin()

after = {
    "ca": requests.get(B + "/ca.crt", verify=False).text,
    "rows": db("select id, tracking_id, status, cert_type, serial_number, coalesce(user_id::text,''), requester_email, issued_at, revoked_at from certificate_requests order by id"),
    "users": db("select id, username, email, role, password_hash, must_change_password, is_active from users order by id"),
    "serial": sh(COMPOSE + ["exec", "-T", "backend", "cat", "/ca-data/serial"]).stdout.strip(),
    "crl": crl_serials(),
}
check("same CA certificate", after["ca"] == before["ca"])
check("all certificate records identical (ids, status, types, serials, owners, dates)", after["rows"] == before["rows"])
check("user accounts identical (incl. password hashes)", after["users"] == before["users"])
check("serial counter restored", after["serial"] == before["serial"], after["serial"])
check("revoked certificate still on the CRL", after["crl"] == before["crl"] and len(after["crl"]) == 1, after["crl"])
key_mode = sh(COMPOSE + ["exec", "-T", "backend", "stat", "-c", "%a %U", "/ca-data/ca.key"]).stdout.strip()
check("restored key permissions", key_mode.startswith("600"), key_mode)
alice = requests.Session(); alice.verify = False
r = alice.post(B + "/login", data={"login": "alice", "password": "alice-own-password"}, allow_redirects=False)
check("Alice signs in with her own password", r.status_code == 302 and r.headers["location"] == "/")
mine = alice.get(B + "/status").text
check("Alice sees her certificates", "alice-laptop" in mine and "alice-pending" in mine)
issued_cert = c1
new = issue(a, "post", "post-restore")
check("new certificate continues numbering (no id/serial clash)", new["id"] == 5 and int(new["serial"]) == int(before["serial"]), f"id {new['id']} serial {new['serial']}")
cert_ok = subprocess.run(["openssl", "verify", "-CAfile", "/dev/stdin", str(W / "post.csr")], capture_output=True)
pem = db(f"select certificate_pem from certificate_requests where id={c1['id']}")
(W / "c1.crt").write_text(pem); (W / "ca.crt").write_text(after["ca"])
check("certificate issued before the loss still verifies", "OK" in subprocess.run(["openssl", "verify", "-CAfile", str(W / "ca.crt"), str(W / "c1.crt")], capture_output=True, text=True).stdout)
check("dashboard after restore", a.get(B + "/admin/dashboard").status_code == 200)
check("second restore refused", a.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", blob)}, data={"passphrase": PASS},
                                       allow_redirects=False).headers.get("location") == "/admin/dashboard")
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
