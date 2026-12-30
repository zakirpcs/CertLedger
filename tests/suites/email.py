"""Email notifications: SMTP settings page, test email, notices and expiry reminders,
against a throwaway stack and a local SMTP server (helpers/smtp_sink.py) on the test network."""
import email, email.policy, os, re, subprocess, sys, pathlib, time, urllib3
import requests
from playwright.sync_api import sync_playwright
urllib3.disable_warnings()
B = "https://127.0.0.1:18443"
D = pathlib.Path(sys.argv[1]); W = D / "em"; W.mkdir(parents=True, exist_ok=True)
TESTS = pathlib.Path(__file__).resolve().parent.parent
COMPOSE = ["docker", "compose", "-f", str(TESTS / "compose.yml")]
ENV = {**os.environ, "BACKEND_TAG": "test-new"}
ADMIN_PW = "TestAdmin-Pass-1234"
SINK = "certledger-test-smtp"
SMTP_PASS = "sink-Pass-9876"
OUT = W / "mail"
results = []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail and not cond else ""))


def db(sql):
    return subprocess.run(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql], capture_output=True, text=True, env=ENV).stdout.strip()


def session(login, pw):
    s = requests.Session(); s.verify = False
    r = s.post(B + "/login", data={"login": login, "password": pw}, allow_redirects=False); assert r.status_code == 302, r.status_code
    return s


def csr(name, cn):
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"), "-out", str(W / f"{name}.csr"),
                    "-subj", f"/CN={cn}/O=Example Org/C=BD"], capture_output=True, check=True)
    return (W / f"{name}.csr").read_text()


def mails():
    return [email.message_from_string(p.read_text(), policy=email.policy.default) for p in sorted(OUT.glob("*.eml"))]


def wait_mail(n, timeout=15):
    end = time.time() + timeout
    while time.time() < end and len(mails()) < n:
        time.sleep(0.3)
    return mails()


def body(m):
    return m.get_body(("plain",)).get_content()


SETTINGS = {"enabled": "on", "host": "smtp", "port": "2525", "security": "starttls", "username": "certledger",
            "from_address": "certledger@example.test", "from_name": "CertLedger CA", "base_url": "https://certs.example.test",
            "admin_addresses": "pki-team@example.test", "notify_new_request": "on", "notify_signed": "on",
            "notify_rejected": "on", "notify_revoked": "on", "notify_expiry": "on", "expiry_days": "30, 7"}


def save(s, **over):
    data = {**SETTINGS, **over}
    return s.post(B + "/admin/email", data={k: v for k, v in data.items() if v is not None}, allow_redirects=False)


# --- stack and SMTP server -------------------------------------------------
subprocess.run(["docker", "rm", "-f", SINK], capture_output=True)
subprocess.run(COMPOSE + ["down", "-v"], capture_output=True, env=ENV)
assert subprocess.run(COMPOSE + ["up", "-d", "--wait"], capture_output=True, env=ENV).returncode == 0
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=smtp",
                "-keyout", str(W / "sink.key"), "-out", str(W / "sink.crt")], capture_output=True, check=True)
OUT.mkdir(exist_ok=True)
assert subprocess.run(["docker", "run", "-d", "--name", SINK, "--network", "certledger-test_default", "--network-alias", "smtp",
                       "-v", f"{TESTS / 'helpers'}:/h:ro", "-v", f"{W}:/w", "python:3.12-slim",
                       "python", "/h/smtp_sink.py", "2525", "/w/mail", "/w/sink.crt", "/w/sink.key", "certledger", SMTP_PASS],
                      capture_output=True).returncode == 0
try:
    a = session("admin", ADMIN_PW)
    a.post(B + "/admin/setup", data={"ca_cn": "Email Test Root CA", "ca_org": "Test", "ca_country": "BD", "validity_days": 3650})
    a.post(B + "/admin/users", data={"name": "Uma User", "username": "uma", "email": "uma@example.test", "role": "user",
                                     "password_mode": "set", "password": "uma-initial-pass", "confirm_password": "uma-initial-pass"})
    u = session("uma", "uma-initial-pass")
    u.post(B + "/account/password", data={"current_password": "uma-initial-pass", "new_password": "uma-own-password", "confirm_password": "uma-own-password"})
    u = session("uma", "uma-own-password")

    # ═══ Page and access ═══
    r = a.get(B + "/admin/email")
    check("settings page opens, email off by default", r.status_code == 200 and "Email is off" in r.text and 'href="/admin/email"' in r.text)
    check("non-admin can't open it", u.get(B + "/admin/email", allow_redirects=False).status_code in (302, 303, 403))
    check("non-admin can't save it", u.post(B + "/admin/email", data=SETTINGS, allow_redirects=False).status_code in (302, 303, 403)
          and db("select count(*) from app_settings") == "0")

    # ═══ Validation ═══
    for over, field, label in (({"host": "http://smtp.example.test"}, "host", "host with scheme"),
                               ({"port": "70000"}, "port", "port out of range"),
                               ({"security": "magic"}, "security", "unknown security"),
                               ({"from_address": "not-an-address"}, "from_address", "bad sender"),
                               ({"base_url": "ftp://x"}, "base_url", "bad link address"),
                               ({"admin_addresses": "ok@example.test, broken"}, "admin_addresses", "bad admin address"),
                               ({"expiry_days": "soon"}, "expiry_days", "no reminder days"),
                               ({"host": ""}, "host", "enabled without a server"),
                               ({"security": "none", "password": "x"}, "security", "password without encryption")):
        r = save(a, **over)
        check(f"refused: {label}", r.status_code == 400 and f'id="e_{field}"' in r.text
              and re.search(rf'class="[^"]*is-invalid[^"]*" id="e_{field}"', r.text), r.status_code)
    check("nothing saved after refusals", db("select count(*) from app_settings") == "0")

    # ═══ Saving, password at rest ═══
    r = save(a, password="wrong-password", verify_tls="on", expiry_days="7, 30, 30, 900")
    check("valid settings saved", r.status_code == 303 and "notice=saved" in r.headers["location"])
    raw = db("select value from app_settings where key='email'")
    check("password stored encrypted, not in clear", raw and "wrong-password" not in raw and '"password_enc": "' in raw)
    check("reminder days cleaned (sorted, unique, ≤365)", '"expiry_days": "30, 7"' in raw, raw[-200:])
    page = a.get(B + "/admin/email").text
    check("page never shows the password", "wrong-password" not in page and "Saved. Leave blank to keep it." in page and "Email is on" in page)
    check("change recorded in activity log", "Changed email settings" in db("select summary from audit_events where action='email.settings_changed'"))

    # ═══ Test email: failures are explained ═══
    r = a.post(B + "/admin/email/test", data={"to": "admin@example.test"})
    check("self-signed mail server refused while checking certificates", r.status_code == 502 and "certificate isn" in r.text, r.text[:0])
    save(a)                                    # verify_tls off, password kept (blank)
    r = a.post(B + "/admin/email/test", data={"to": "admin@example.test"})
    check("wrong SMTP password explained", r.status_code == 502 and "refused the username or password" in r.text)
    check("failure shown in Status and activity log", "refused the username or password" in a.get(B + "/admin/email").text
          and db("select count(*) from audit_events where action='email.failed'") == "2")
    save(a, password=SMTP_PASS)
    r = a.post(B + "/admin/email/test", data={"to": "admin@example.test"})
    got = wait_mail(1)
    check("test email sent", r.status_code == 200 and "Test email sent to admin@example.test" in r.text and len(got) == 1)
    m = got[0]
    check("test email: subject, sender, recipient", m["Subject"] == "[CertLedger] Test email" and m["From"] == "CertLedger CA <certledger@example.test>"
          and m["To"] == "admin@example.test" and "smtp:2525" in body(m))
    check("a success clears the old failure from Status", "Last failure" not in a.get(B + "/admin/email").text)
    save(a)                                    # blank password keeps the saved one
    check("saving with a blank password keeps it", a.post(B + "/admin/email/test", data={"to": "admin@example.test"}).status_code == 200 and len(wait_mail(2)) == 2)
    check("invalid test address refused", a.post(B + "/admin/email/test", data={"to": "nobody"}).status_code == 400)
    r = save(a, from_name="Evil\r\nBcc: victim@example.test")
    a.post(B + "/admin/email/test", data={"to": "admin@example.test"})
    m = wait_mail(4)[-1]
    check("no header injection through the sender name", m["Bcc"] is None and "victim" not in (m["X-Envelope-To"] or ""))
    save(a)

    # ═══ Notices ═══
    n0 = len(mails())
    r = u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("l.csr", csr("lap", "uma-laptop"))},
               data={"cert_type": "client", "validity_days": "90", "purpose": "VPN"})
    lap = db(f"select id from certificate_requests where tracking_id='{r.json()['tracking_id']}'")
    m = wait_mail(n0 + 1)[-1]
    check("new request → admin list", m["To"] == "pki-team@example.test" and "New request: uma-laptop" in m["Subject"]
          and f"https://certs.example.test/admin/certificate/{lap}" in body(m) and "VPN" in body(m))
    a.post(B + f"/admin/certificate/{lap}/sign", data={"cert_type": "client", "admin_notes": ""})
    m = wait_mail(n0 + 2)[-1]
    tid = r.json()["tracking_id"]
    check("signed → requester", m["To"] == "uma@example.test" and "is ready" in m["Subject"]
          and f"https://certs.example.test/status?id={tid}" in body(m) and db(f"select serial_number from certificate_requests where id={lap}") in body(m))
    r = u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr("pho", "uma-phone"))},
               data={"cert_type": "client", "validity_days": "90"})
    pho = db(f"select id from certificate_requests where tracking_id='{r.json()['tracking_id']}'")
    a.post(B + f"/admin/certificate/{pho}/reject", data={"admin_notes": "Use the laptop certificate instead"})
    m = wait_mail(n0 + 4)[-1]
    check("rejected → requester, with the reason", m["To"] == "uma@example.test" and "rejected" in m["Subject"]
          and "Use the laptop certificate instead" in body(m))
    a.post(B + f"/admin/certificate/{lap}/revoke", data={"revocation_reason": "keyCompromise"})
    m = wait_mail(n0 + 5)[-1]
    check("revoked → requester", m["To"] == "uma@example.test" and "revoked" in m["Subject"] and "keyCompromise" in body(m))
    check("all notices are marked automatic", all(x["Auto-Submitted"] == "auto-generated" for x in mails()))

    # admin addresses blank → administrators' own addresses
    admin_id = db("select id from users where username='admin'")
    db(f"update users set email='ca-admin@example.test' where id={admin_id}")
    save(a, admin_addresses="")
    n1 = len(mails())
    u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("t.csr", csr("tab", "uma-tablet"))}, data={"cert_type": "client", "validity_days": "90"})
    m = wait_mail(n1 + 1)[-1]
    check("blank admin list → administrators' own addresses", m["To"] == "ca-admin@example.test")
    save(a, notify_signed=None)
    n2 = len(mails())
    tab = db("select id from certificate_requests where common_name='uma-tablet'")
    a.post(B + f"/admin/certificate/{tab}/sign", data={"cert_type": "client", "admin_notes": ""})
    time.sleep(3)
    check("a notice that's turned off isn't sent", len(mails()) == n2)
    save(a, enabled=None)
    u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("w.csr", csr("wat", "uma-watch"))}, data={"cert_type": "client", "validity_days": "90"})
    time.sleep(3)
    check("nothing is sent while email is off", len(mails()) == n2)
    save(a, admin_addresses="pki-team@example.test", expiry_copy_admins="on")

    # ═══ Expiry reminders ═══
    def issue(name, cn, days, owner="ops@example.test"):
        r = a.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr(name, cn), "cert_type": "client",
                   "requester_name": "Ops", "requester_email": owner, "validity_days": days})
        assert r.status_code == 200, r.text
        return db(f"select id from certificate_requests where common_name='{cn}' order by id desc limit 1")
    soon = issue("soon", "soon.example.test", 365)
    db(f"update certificate_requests set expires_at = now() at time zone 'utc' + interval '20 days' where id={soon}")
    old = issue("old", "renewed.example.test", 365)
    db(f"update certificate_requests set expires_at = now() at time zone 'utc' + interval '5 days' where id={old}")
    issue("new", "renewed.example.test", 365)
    later = issue("later", "later.example.test", 365)
    n3 = len(mails())
    r = a.post(B + "/admin/email/reminders")
    got = wait_mail(n3 + 1)
    new = got[n3:]
    check("reminder sent only for the certificate that's due and not renewed", r.status_code == 200 and "Sent 1 expiry reminder" in r.text
          and len(new) == 1 and "soon.example.test expires in" in new[0]["Subject"], [x["Subject"] for x in new])
    m = new[0]
    check("reminder goes to the owner with an admin copy, and links to renewal", m["To"] == "ops@example.test, pki-team@example.test"
          and "/status?id=" in body(m) and "press Renew" in body(m) and "same names" in body(m))
    r = a.post(B + "/admin/email/reminders")
    check("a reminder is sent once per threshold", "No reminders are due" in r.text and len(mails()) == n3 + 1)
    db(f"update certificate_requests set expires_at = now() at time zone 'utc' + interval '3 days' where id={soon}")
    a.post(B + "/admin/email/reminders")
    m = wait_mail(n3 + 2)[-1]
    check("next threshold (7 days) sends the second reminder", len(mails()) == n3 + 2 and ("expires in 2 days" in m["Subject"] or "expires in 3 days" in m["Subject"]))
    check("renewed certificate marked as done, no mail", db(f"select expiry_reminders_sent from certificate_requests where id={old}") == "[7, 30]")
    check("reminder runs recorded in the activity log", db("select count(*) from audit_events where action='email.reminders_sent'") == "2")
    check("activity log has an Email filter", "Email" in a.get(B + "/admin/activity?category=email").text
          and "Sent a test email" in a.get(B + "/admin/activity?category=email").text)

    # ═══ Restart: settings kept, encrypted password still readable ═══
    subprocess.run(COMPOSE + ["restart", "backend"], capture_output=True, env=ENV); time.sleep(6)
    a = session("admin", ADMIN_PW)
    n4 = len(mails())
    check("after restart the saved password still works", a.post(B + "/admin/email/test", data={"to": "admin@example.test"}).status_code == 200 and len(wait_mail(n4 + 1)) == n4 + 1)
    logs = subprocess.run(COMPOSE + ["logs", "backend"], capture_output=True, text=True, env=ENV).stdout
    check("no tracebacks in the backend log", "Traceback" not in logs, logs[-1500:])

    # ═══ Browser ═══
    errs = []
    (D / "browser").mkdir(exist_ok=True)
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        for width, name in ((1280, "email-settings"), (390, "email-settings-phone")):
            c = b.new_context(ignore_https_errors=True, viewport={"width": width, "height": 900})
            p = c.new_page(); p.on("pageerror", lambda e: errs.append(str(e)))
            p.goto(B + "/login"); p.fill("#login", "admin"); p.fill("#password", ADMIN_PW); p.click("#loginBtn"); p.wait_for_url("**/admin/**")
            p.goto(B + "/admin/email")
            if width == 1280:
                check("browser: Authority menu has the page", p.locator("a.dropdown-item[href='/admin/email']").count() == 1)
                p.select_option("#e_security", "ssl")
                check("browser: a custom port is kept when security changes", p.input_value("#e_port") == "2525")
                p.fill("#e_port", "587"); p.select_option("#e_security", "ssl")
                check("browser: a standard port follows the security choice", p.input_value("#e_port") == "465")
                p.select_option("#e_security", "starttls"); p.fill("#e_port", "2525")
                p.click("#useThisAddress")
                check("browser: 'Use this page's address' fills the link address", p.input_value("#e_base_url") == B)
                p.click("form#emailForm button[type=submit]"); p.wait_for_url("**notice=saved")
                check("browser: save works (CSRF token added)", p.locator(".alert-success").count() == 1)
                p.click("button:has-text('Send test email')"); p.wait_for_load_state()
                check("browser: test email from the page", "Test email sent" in p.content())
            else:
                over = p.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                check("browser: phone layout has no sideways scroll", not over)
            p.screenshot(path=str(D / "browser" / f"{name}.png"), full_page=True)
        b.close()
    check("browser: no script errors", not errs, errs)
finally:
    subprocess.run(["docker", "rm", "-f", SINK], capture_output=True)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
