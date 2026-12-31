"""Audit log + two-factor sign-in, on the throwaway stack (172.31.250.0/24, 127.0.0.1:18443)."""
import base64, hashlib, hmac, os, re, struct, subprocess, sys, time, pathlib, html, json, urllib3
import requests
urllib3.disable_warnings()
B = "https://127.0.0.1:18443"
D = pathlib.Path(sys.argv[1]); W = D / "ma"; W.mkdir(exist_ok=True)
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
ADMIN_PW = "TestAdmin-Pass-1234"
results = []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail and not cond else ""))


def sh(args, tag="test-new", **kw):
    return subprocess.run(args, capture_output=True, text=True, env={**os.environ, "BACKEND_TAG": tag}, **kw)


def db(sql):
    return sh(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql]).stdout.strip()


def up(tag, fresh=False):
    if fresh:
        sh(COMPOSE + ["down", "-v"], tag)
    r = sh(COMPOSE + ["up", "-d", "--wait"], tag); assert r.returncode == 0, r.stderr[-800:]


def session(login, pw, expect=302):
    s = requests.Session(); s.verify = False
    r = s.post(B + "/login", data={"login": login, "password": pw}, allow_redirects=False)
    assert r.status_code == expect, (login, r.status_code, r.text[:300])
    return s, r


def csr(name, cn, san=None):
    a = ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"), "-out", str(W / f"{name}.csr"), "-subj", f"/CN={cn}"]
    if san: a += ["-addext", f"subjectAltName={san}"]
    subprocess.run(a, capture_output=True, check=True); return (W / f"{name}.csr").read_text()


# Independent TOTP for the test side (RFC 6238, SHA-1, 6 digits, 30 s)
def totp(secret, offset=0):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    step = int(time.time()) // 30 + offset
    d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 15
    return str((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


def fresh_code(secret, used):
    """A code for a step not used yet (codes work once): wait for the next step if needed."""
    while True:
        c = totp(secret)
        if c not in used:
            used.add(c); return c
        time.sleep(1)


def events(where="true"):
    return db(f"select action || '|' || coalesce(actor,'') || '|' || summary from audit_events where {where} order by id")


# ═══ 0. The app's TOTP against the RFC 6238 test vectors (SHA-1 seed "12345678901234567890") ═══
up("test-new", fresh=True)
vec = sh(COMPOSE + ["exec", "-T", "backend", "python", "-c",
    "import base64,app.mfa as m;s=base64.b32encode(b'12345678901234567890').decode();"
    "print(','.join(m._code(s, t//30) for t in (59,1111111109,1111111111,1234567890,2000000000,20000000000)))"]).stdout.strip()
check("TOTP matches RFC 6238 test vectors", vec == "287082,081804,050471,005924,279037,353130", vec)

# ═══ 1. Upgrade: the version now live (da8f3b6) → this one ═══
up("test-old-da8f3b6", fresh=True)
a, _ = session("admin", ADMIN_PW)
a.post(B + "/admin/setup", data={"ca_cn": "MFA Test Root CA", "ca_org": "Test", "ca_country": "BD", "validity_days": 3650})
a.post(B + "/admin/users", data={"name": "Bina Bose", "username": "bina", "email": "bina@example.test", "role": "user",
                                 "password_mode": "set", "password": "bina-initial-pass", "confirm_password": "bina-initial-pass"})
users_before = db("select id, username, role, password_hash from users order by id")
up("test-new")
cols = db("select string_agg(column_name, ',' order by column_name) from information_schema.columns where table_name='users' and column_name in ('totp_secret','totp_enabled_at','totp_last_step','recovery_codes')")
check("upgrade adds the two-factor columns", cols == "recovery_codes,totp_enabled_at,totp_last_step,totp_secret", cols)
check("upgrade creates audit_events", db("select to_regclass('audit_events')") == "audit_events")
check("upgrade keeps accounts unchanged", db("select id, username, role, password_hash from users order by id") == users_before)
fk = db("select confdeltype from pg_constraint where conrelid='audit_events'::regclass and contype='f'")
check("audit actor FK is ON DELETE SET NULL", fk == "n", fk)
a, _ = session("admin", ADMIN_PW)
check("old session cookie still works after upgrade", a.get(B + "/admin/dashboard").status_code == 200)

# ═══ 2. Activity log: everything is recorded ═══
dash = a.get(B + "/admin/dashboard").text
check("dashboard warns: admin still uses the .env password", "still uses the initial password" in dash)
check("dashboard has no permanent two-factor reminder", "Turn on two-factor sign-in" not in dash)
_s, _r = session("admin", ADMIN_PW)
check("sign-in leaves a one-time two-factor hint (toast) for this admin", _r.cookies.get("cl_hint") == "2fa")

session("admin", "wrong-password-1", expect=401)
session("nobody-here", "my-secret-password-typed-in-wrong-box", expect=401)
ev = events("action='auth.sign_in_failed'")
check("failed sign-ins recorded (wrong password, unknown account)", "Wrong password" in ev and "no such account" in ev, ev)
check("typed name of unknown account is not stored", "nobody-here" not in db("select string_agg(coalesce(actor,'')||coalesce(target,'')||summary, ' ') from audit_events"))
check("sign-in recorded with IP", db("select count(*) from audit_events where action='auth.sign_in' and actor='admin' and ip is not null") >= "1")

srv = a.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr("srv", "web.example.test", "DNS:web.example.test"), "cert_type": "server",
             "requester_name": "Ops", "requester_email": "ops@example.test", "validity_days": 90}).json()
b, _ = session("bina", "bina-initial-pass")
b.post(B + "/account/password", data={"current_password": "bina-initial-pass", "new_password": "bina-own-password-1", "confirm_password": "bina-own-password-1"})
reqs = []
for n in ("bina-laptop", "bina-phone", "bina-tablet"):
    r = b.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr(n, n))}, data={"cert_type": "client"})
    reqs.append(int(db(f"select id from certificate_requests where tracking_id='{r.json()['tracking_id']}'")))
check("users can't open the activity log", b.get(B + "/admin/activity", allow_redirects=False).headers.get("location") == "/")
a.post(B + f"/admin/certificate/{reqs[0]}/sign", data={"cert_type": "client", "admin_notes": ""})
a.post(B + f"/admin/certificate/{reqs[1]}/reject", data={"admin_notes": "Use the laptop certificate"})
a.post(B + f"/admin/certificate/{reqs[2]}/delete")
a.post(B + f"/admin/certificate/{reqs[0]}/revoke", data={"revocation_reason": "Key Compromise", "admin_notes": ""})
bina_id = db("select id from users where username='bina'")
a.post(B + f"/admin/users/{bina_id}/edit", data={"name": "Bina Bose", "username": "bina", "email": "bina@example.test", "department": "Ops", "role": "user"})
a.post(B + f"/admin/users/{bina_id}/toggle"); a.post(B + f"/admin/users/{bina_id}/toggle")
a.post(B + f"/admin/users/{bina_id}/reset")
a.post(B + "/admin/users", data={"name": "Temp Person", "username": "temp", "role": "user"})
temp_id = db("select id from users where username='temp'")
a.post(B + f"/admin/users/{temp_id}/delete")
a.post(B + "/admin/backup", data={"passphrase": "correct horse battery staple", "confirm_passphrase": "correct horse battery staple"})

acts = db("select string_agg(distinct action, ',') from audit_events").split(",")
want = ["auth.sign_in", "auth.sign_in_failed", "auth.password_changed", "certificate.issued", "certificate.requested",
        "certificate.signed", "certificate.rejected", "certificate.deleted", "certificate.revoked", "user.created",
        "user.updated", "user.disabled", "user.enabled", "user.password_reset", "user.deleted", "ca.backup_downloaded"]
check("every action type recorded", all(w in acts for w in want), sorted(set(want) - set(acts)))
check("the actor is the person who acted",
      db("select actor from audit_events where action='certificate.requested' limit 1") == "bina"
      and db("select actor from audit_events where action='certificate.signed'") == "admin")
check("edit records what changed", "department (none) → Ops" in db("select summary from audit_events where action='user.updated'"))
check("rejection keeps the reason", "Use the laptop certificate" in db("select summary from audit_events where action='certificate.rejected'"))
check("revocation records serial and reason", re.search(r"serial \d+ \(reason: Key Compromise\)", db("select summary from audit_events where action='certificate.revoked'")))
check("passwords never appear in the log", not any(p in db("select string_agg(summary, ' ') from audit_events") for p in ("bina-own-password-1", "bina-initial-pass", ADMIN_PW, "correct horse")))

page = a.get(B + f"/admin/certificate/{reqs[0]}").text
check("certificate page shows its history (requested → signed → revoked)",
      page.find("Requested a client") < page.find("Signed a client") < page.find("Revoked bina-laptop") and "History" in page)
act = a.get(B + "/admin/activity")
check("activity page loads and lists events", act.status_code == 200 and "Activity log" in act.text and "Revoked bina-laptop" in act.text)
check("filter: Certificates only", "Created account" not in a.get(B + "/admin/activity?category=certificates").text
      and "Revoked" in a.get(B + "/admin/activity?category=certificates").text)
r = a.get(B + "/admin/activity", params={"q": "bina-phone"}).text
check("search finds by certificate name", "Rejected the request for bina-phone" in r and "Revoked bina-laptop" not in r)
check("search by IP", a.get(B + "/admin/activity", params={"q": "172.31.250."}).text.count("<tr>") > 3)
check("search with SQL wildcards is harmless", a.get(B + "/admin/activity", params={"q": "%' or 1=1 --"}).status_code == 200)
check("bad category is ignored", a.get(B + "/admin/activity?category=x'").status_code == 200)
db("insert into audit_events (at, actor, action, summary) select now() - (g || ' minutes')::interval, 'loadtest', 'auth.sign_in', 'Signed in' from generate_series(1, 120) g")
p3 = a.get(B + "/admin/activity?page=3").text
total_ev = int(db("select count(*) from audit_events"))
check("paging: 50 per page", f"Showing 101–{min(150, total_ev)} of {total_ev}" in p3 and p3.count("<tr>") == 1 + min(50, total_ev - 100), re.findall(r"Showing [^<]+", p3))
check("page beyond the end shows the last page", a.get(B + "/admin/activity?page=999").status_code == 200)

# ═══ 3. Two-factor sign-in ═══
pg = a.get(B + "/account/2fa").text
check("2FA page: off, with Set up button", "Set up two-factor sign-in" in pg)
a.post(B + "/account/2fa/start")
pg = a.get(B + "/account/2fa").text
secret = re.search(r'id="totpSecret">([^<]+)<', pg).group(1).replace(" ", "")
check("setup shows a QR code and a 32-character key", "<svg" in pg and len(secret) == 32, len(secret))
same_qr = sh(COMPOSE + ["exec", "-T", "backend", "python", "-c",
    f"import app.mfa as m; print(m.qr_svg(m.provisioning_uri('{secret}', 'admin')))"]).stdout.strip()
check("QR encodes otpauth://totp/CertLedger:admin with this key", same_qr and same_qr in pg)
check("2FA not active until confirmed", db("select totp_enabled_at is null from users where username='admin'") == "t")
other, _ = session("admin", ADMIN_PW)       # a second session, signed in without a code
r = a.post(B + "/account/2fa/enable", data={"code": "000000"})
check("wrong confirmation code refused", r.status_code == 400 and "isn't right" in html.unescape(r.text))
used = set()
r = a.post(B + "/account/2fa/enable", data={"code": fresh_code(secret, used)})
codes = re.findall(r"<li><code>([a-z0-9]{5}-[a-z0-9]{5})</code></li>", r.text)
check("turning on shows 8 recovery codes once", r.status_code == 200 and len(codes) == 8 and "shown only now" in r.text, len(codes))
check("recovery codes stored only as hashes", all(c not in db("select recovery_codes from users where username='admin'") for c in codes))
check("this session continues", a.get(B + "/admin/dashboard", allow_redirects=False).status_code == 200)
check("other sessions are signed out", other.get(B + "/admin/dashboard", allow_redirects=False).status_code == 302)
check("dashboard still has no two-factor reminder", "Turn on two-factor sign-in" not in a.get(B + "/admin/dashboard").text)
check("users list shows the 2FA badge", "cl-2fa-badge" in a.get(B + "/admin/users?q=admin").text)

# Sign-in now needs the code
s, r = session("admin", ADMIN_PW)
check("password alone → code page, no session yet", r.headers["location"] == "/login/verify" and "cl_user" not in s.cookies and "cl_mfa" in s.cookies)
check("admin pages closed before the code", s.get(B + "/admin/dashboard", allow_redirects=False).headers.get("location", "").startswith("/login"))
mfa_cookie = [c for c in s.cookies if c.name == "cl_mfa"][0]
check("pending cookie: HttpOnly, Secure, path /login", mfa_cookie.secure and mfa_cookie.path == "/login" and mfa_cookie.has_nonstandard_attr("HttpOnly"))
v = s.get(B + "/login/verify").text
check("code page names the account", "Two-factor sign-in" in v and "admin" in v)
r = s.post(B + "/login/verify", data={"code": "123456"}, allow_redirects=False)
check("wrong code refused and recorded", r.status_code == 401 and db("select count(*) from audit_events where action='auth.2fa_failed'") == "1")
good = fresh_code(secret, used)
r = s.post(B + "/login/verify", data={"code": good}, allow_redirects=False)
check("right code → signed in", r.status_code == 302 and r.headers["location"] == "/admin/dashboard" and s.get(B + "/admin/dashboard").status_code == 200)
check("sign-in recorded as two-factor", db("select summary from audit_events where action='auth.sign_in' order by id desc limit 1") == "Signed in with two-factor")
s2, _ = session("admin", ADMIN_PW)
r = s2.post(B + "/login/verify", data={"code": good}, allow_redirects=False)
check("a code can't be used twice", r.status_code == 401)
s3, _ = session("admin", ADMIN_PW)
r = s3.post(B + "/login/verify", data={"code": " ".join([good[:3], good[3:]]) + "x"}, allow_redirects=False)
check("garbage code refused", r.status_code == 401)
s4 = requests.Session(); s4.verify = False
check("no pending cookie → back to sign-in", s4.get(B + "/login/verify", allow_redirects=False).headers["location"] == "/login?notice=2fa-expired")
s4.cookies.set("cl_mfa", "eyJ1aWQiOjF9.forged.sig", path="/login")
check("forged pending cookie refused", s4.post(B + "/login/verify", data={"code": totp(secret)}, allow_redirects=False).headers["location"].startswith("/login?notice"))
# recovery code
s6, _ = session("admin", ADMIN_PW)
r = s6.post(B + "/login/verify", data={"code": codes[0].upper()}, allow_redirects=False)
check("recovery code signs in (case-insensitive)", r.status_code == 302 and "7 left" in db("select summary from audit_events where action='mfa.recovery_used'"))
s7, _ = session("admin", ADMIN_PW)
check("a recovery code works once", s7.post(B + "/login/verify", data={"code": codes[0]}, allow_redirects=False).status_code == 401)
check("account page: 7 of 8 left", "7 of 8</strong> left" in a.get(B + "/account/2fa").text)
# throttling
s8, _ = session("admin", ADMIN_PW)
codes_seen = [s8.post(B + "/login/verify", data={"code": f"{i:06d}"}, allow_redirects=False).status_code for i in range(5)]
r = s8.post(B + "/login/verify", data={"code": totp(secret)}, allow_redirects=False)
check("wrong codes throttled (even a right one is refused while blocked)", r.status_code == 429, (codes_seen, r.status_code))
sh(COMPOSE + ["restart", "backend"]); time.sleep(3)
up("test-new")
a, _ = session("admin", ADMIN_PW)
r = a.post(B + "/login/verify", data={"code": fresh_code(secret, used)}, allow_redirects=False)
check("after the throttle clears, the right code works", r.status_code == 302)
# new recovery codes
r = a.post(B + "/account/2fa/recovery", data={"code": "111111"})
check("new recovery codes need a right code", r.status_code == 400)
r = a.post(B + "/account/2fa/recovery", data={"code": fresh_code(secret, used)})
codes2 = re.findall(r"<li><code>([a-z0-9]{5}-[a-z0-9]{5})</code></li>", r.text)
check("new set of 8 codes", len(codes2) == 8 and not set(codes2) & set(codes))
s9, _ = session("admin", ADMIN_PW)
check("old recovery codes stop working", s9.post(B + "/login/verify", data={"code": codes[1]}, allow_redirects=False).status_code == 401)

# Bina turns it on; admin resets it for her
tmp = re.search(r'id="tempPassword">([^<]+)<', a.post(B + f"/admin/users/{bina_id}/reset").text).group(1)
b, _ = session("bina", tmp)
b.post(B + "/account/password", data={"current_password": tmp, "new_password": "bina-own-password-2", "confirm_password": "bina-own-password-2"})
b.post(B + "/account/2fa/start")
bsecret = re.search(r'id="totpSecret">([^<]+)<', b.get(B + "/account/2fa").text).group(1).replace(" ", "")
bused = set()
b.post(B + "/account/2fa/enable", data={"code": fresh_code(bsecret, bused)})
check("a user (not admin) can turn on 2FA, in the portal layout", "Two-factor sign-in is on" in b.get(B + "/account/2fa").text or db("select totp_enabled_at is not null from users where username='bina'") == "t")
check("user's 2FA page uses the portal layout", "cl-area-pill" not in b.get(B + "/account/2fa").text)
r = a.post(B + f"/admin/users/{bina_id}/reset-2fa")
check("admin resets a user's two-factor", "turned off for Bina" in html.unescape(r.text) and db("select totp_secret is null and totp_enabled_at is null from users where username='bina'") == "t")
check("...which signs her out", b.get(B + "/", allow_redirects=False).status_code == 302)
check("...and is recorded", "Turned off two-factor sign-in for bina" in db("select summary from audit_events where action='user.2fa_reset'"))
admin_id = db("select id from users where username='admin'")
r = a.post(B + f"/admin/users/{admin_id}/reset-2fa")
check("admins can't reset their own 2FA from the Users page", "use Two-factor sign-in in the menu" in html.unescape(r.text))
check("non-admin can't call reset-2fa", session("bina", "bina-own-password-2")[0].post(B + f"/admin/users/{bina_id}/reset-2fa", allow_redirects=False).status_code == 302)

# Turn off (own): needs password + code
r = a.post(B + "/account/2fa/disable", data={"password": "nope", "code": totp(secret)})
check("turning off needs the password", r.status_code == 401)
r = a.post(B + "/account/2fa/disable", data={"password": ADMIN_PW, "code": "000000"})
check("turning off needs a right code", r.status_code == 400)
a.post(B + "/account/2fa/disable", data={"password": ADMIN_PW, "code": fresh_code(secret, used)})
check("turned off and recorded", db("select totp_secret is null from users where username='admin'") == "t" and "mfa.disabled" in db("select string_agg(action, ',') from audit_events"))
check("then the password alone signs in", session("admin", ADMIN_PW)[1].headers["location"] == "/admin/dashboard")

# ═══ 4. Console recovery ═══
a.post(B + "/account/2fa/start")
secret = re.search(r'id="totpSecret">([^<]+)<', a.get(B + "/account/2fa").text).group(1).replace(" ", ""); used = set()
a.post(B + "/account/2fa/enable", data={"code": fresh_code(secret, used)})
out = sh(COMPOSE + ["exec", "-T", "backend", "python", "-m", "app.console", "reset-2fa", "admin"])
check("console reset-2fa works", out.returncode == 0 and db("select totp_secret is null from users where username='admin'") == "t", out.stdout + out.stderr)
out = sh(COMPOSE + ["exec", "-T", "backend", "python", "-m", "app.console", "reset-password", "admin"])
tmp = re.search(r"Temporary password for admin: (\S+)", out.stdout)
check("console reset-password prints a temporary password", tmp is not None)
s, r = session("admin", tmp.group(1))
check("...which must be changed at sign-in", r.headers["location"] == "/account/password")
s.post(B + "/account/password", data={"current_password": tmp.group(1), "new_password": ADMIN_PW + "-new", "confirm_password": ADMIN_PW + "-new"})
check("console actions recorded as 'server console'", db("select count(*) from audit_events where actor='server console'") == "2")
check("console: unknown account → exit 1", sh(COMPOSE + ["exec", "-T", "backend", "python", "-m", "app.console", "reset-2fa", "ghost"]).returncode == 1)
check("console: bad usage → exit 2", sh(COMPOSE + ["exec", "-T", "backend", "python", "-m", "app.console", "drop-db"]).returncode == 2)
a, _ = session("admin", ADMIN_PW + "-new")
check("initial-password warning gone once changed", "still uses the initial password" not in a.get(B + "/admin/dashboard").text)

# ═══ 5. Backup and restore carry the log and two-factor ═══
a.post(B + "/account/2fa/start")
secret = re.search(r'id="totpSecret">([^<]+)<', a.get(B + "/account/2fa").text).group(1).replace(" ", ""); used = set()
a.post(B + "/account/2fa/enable", data={"code": fresh_code(secret, used)})
n_events = int(db("select count(*) from audit_events"))
blob = a.post(B + "/admin/backup", data={"passphrase": "correct horse battery staple", "confirm_passphrase": "correct horse battery staple"}).content
check("backup made", len(blob) > 1000)
up("test-new", fresh=True)
n, _ = session("admin", ADMIN_PW)
n.get(B + "/admin/dashboard")
r = n.post(B + "/admin/setup/restore", files={"backup_file": ("b.enc", blob)}, data={"passphrase": "correct horse battery staple"}, allow_redirects=False)
check("restore accepted", r.status_code == 302 and "restored" in r.headers["location"], r.status_code)
check("restored log has the backup's events (+ the restore itself)", int(db("select count(*) from audit_events")) >= n_events + 1, (db("select count(*) from audit_events"), n_events))
check("restore recorded", db("select actor from audit_events where action='ca.restored'") == "admin")
s, r = session("admin", ADMIN_PW + "-new")
check("restored admin still needs the two-factor code", r.headers["location"] == "/login/verify")
r = s.post(B + "/login/verify", data={"code": fresh_code(secret, used)}, allow_redirects=False)
check("...and the same authenticator works", r.status_code == 302)
act = s.get(B + "/admin/activity?q=bina-laptop").text
check("old events visible after restore, newest first", "Revoked bina-laptop" in act and act.find("Revoked") < act.find("Signed a client"))
nid = int(db("select max(id) from audit_events"))
s.get(B + "/logout")
check("new events continue numbering", int(db("select max(id) from audit_events")) == nid + 1)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
