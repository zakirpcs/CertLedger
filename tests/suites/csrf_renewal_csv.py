"""CSRF protection, one-click renewal and CSV export, on the throwaway stack."""
import csv, io, json, os, re, subprocess, sys, pathlib, html, urllib3
import requests
from playwright.sync_api import sync_playwright
urllib3.disable_warnings()
B = "https://127.0.0.1:18443"
D = pathlib.Path(sys.argv[1]); W = D / "cr"; W.mkdir(exist_ok=True)
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
ENV = {**os.environ, "BACKEND_TAG": "test-new"}
ADMIN_PW = "TestAdmin-Pass-1234"
results = []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail and not cond else ""))


def db(sql):
    return subprocess.run(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql], capture_output=True, text=True, env=ENV).stdout.strip()


def session(login, pw):
    s = requests.Session(); s.verify = False
    r = s.post(B + "/login", data={"login": login, "password": pw}, allow_redirects=False); assert r.status_code == 302, r.status_code
    return s


def csr(name, cn, san=None):
    a = ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"), "-out", str(W / f"{name}.csr"), "-subj", f"/CN={cn}/O=Example Org/C=BD"]
    if san: a += ["-addext", f"subjectAltName={san}"]
    subprocess.run(a, capture_output=True, check=True); return (W / f"{name}.csr").read_text()


subprocess.run(COMPOSE + ["down", "-v"], capture_output=True, env=ENV)
assert subprocess.run(COMPOSE + ["up", "-d", "--wait"], capture_output=True, env=ENV).returncode == 0
a = session("admin", ADMIN_PW)
a.post(B + "/admin/setup", data={"ca_cn": "CSRF Test Root CA", "ca_org": "Test", "ca_country": "BD", "validity_days": 3650})
a.post(B + "/admin/users", data={"name": "Uma User", "username": "uma", "email": "uma@example.test", "role": "user",
                                 "password_mode": "set", "password": "uma-initial-pass", "confirm_password": "uma-initial-pass"})
u = session("uma", "uma-initial-pass")
u.post(B + "/account/password", data={"current_password": "uma-initial-pass", "new_password": "uma-own-password", "confirm_password": "uma-own-password"})
uma_id = db("select id from users where username='uma'")

# ═══ CSRF ═══
raw = requests.Session(); raw.verify = False; raw._no_csrf = True
page = raw.get(B + "/login")
tok = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', page.text)
ck = [c for c in raw.cookies if c.name == "cl_csrf"]
check("first visit sets cl_csrf (HttpOnly, Secure) and the page carries a token", tok and ck and ck[0].secure and ck[0].has_nonstandard_attr("HttpOnly"))
r = raw.post(B + "/login", data={"login": "admin", "password": ADMIN_PW}, allow_redirects=False)
check("sign-in without the token refused (403, friendly page)", r.status_code == 403 and "Please try again" in r.text)
r = raw.post(B + "/login", data={"login": "admin", "password": ADMIN_PW, "csrf_token": "0" * 64}, allow_redirects=False)
check("sign-in with a wrong token refused", r.status_code == 403)
r = raw.post(B + "/login", data={"login": "admin", "password": ADMIN_PW, "csrf_token": tok.group(1)}, allow_redirects=False)
check("sign-in with the page's token works", r.status_code == 302)
meta = re.search(r'<meta name="csrf-token" content="([0-9a-f]{64})">', raw.get(B + "/admin/dashboard").text)
check("signed-in pages carry the same token in a meta tag", meta and meta.group(1) == tok.group(1))
before = db(f"select is_active from users where id={uma_id}")
r = raw.post(B + f"/admin/users/{uma_id}/toggle", allow_redirects=False)
check("admin action without the token refused and not done", r.status_code == 403 and db(f"select is_active from users where id={uma_id}") == before)
other = requests.Session(); other.verify = False; other._no_csrf = True
other_tok = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', other.get(B + "/login").text).group(1)
r = raw.post(B + f"/admin/users/{uma_id}/toggle", data={"csrf_token": other_tok}, allow_redirects=False)
check("another browser's token is refused", r.status_code == 403)
r = raw.post(B + "/admin/issue", headers={"Origin": B, "Content-Type": "application/json", "Accept": "application/json"},
             data=json.dumps({"csr_pem": csr("x", "x.example.test"), "cert_type": "client", "requester_name": "X", "requester_email": "x@example.test"}))
check("JSON API without X-CSRF-Token refused with JSON error", r.status_code == 403 and "error" in r.json())
r = raw.post(B + f"/admin/users/{uma_id}/toggle", headers={"X-CSRF-Token": tok.group(1)}, allow_redirects=False)
check("header token accepted", r.status_code == 200 and db(f"select is_active from users where id={uma_id}") != before)
raw.post(B + f"/admin/users/{uma_id}/toggle", headers={"X-CSRF-Token": tok.group(1)})
check("GET pages need no token", raw.get(B + "/admin/users").status_code == 200)
u = session("uma", "uma-own-password")      # disabling her (above) ended her session

# ═══ Renewal ═══
srv = a.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr("srv", "api.example.test", "DNS:api.example.test,IP:10.9.8.7"),
             "cert_type": "server", "requester_name": "Ops", "requester_email": "ops@example.test", "validity_days": 180}).json()
r = u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr("lap", "uma-laptop", "email:uma@example.test"))},
           data={"cert_type": "client", "validity_days": "90"})
tid = r.json()["tracking_id"]; lap_id = db(f"select id from certificate_requests where tracking_id='{tid}'")
a.post(B + f"/admin/certificate/{lap_id}/sign", data={"cert_type": "client", "admin_notes": ""})
st = u.get(B + "/status").text
check("status list has a Renew button for the issued certificate", f"/generate?renew={tid}" in st)
check("...highlighted when it expires within 30 days? (90-day cert: not yet)", "btn-warning" not in st)
db(f"update certificate_requests set expires_at = now() + interval '10 days' where id={lap_id}")
check("...highlighted once it expires within 30 days", "btn-warning" in u.get(B + "/status").text)
g = u.get(B + f"/generate?renew={tid}").text
data = json.loads(html.unescape(re.search(r'<script type="application/json" id="renewData">(.*?)</script>', g, re.S).group(1)))
check("renewal pre-fill: name, type, SANs, validity, org", data["cn"] == "uma-laptop" and data["cert_type"] == "client"
      and data["sans"] == ["email:uma@example.test"] and data["validity"] == 90 and data["org"] == "Example Org" and data["country"] == "BD", data)
check("renewal banner and hidden renews field", "Renewing uma-laptop" in g and f'name="renews" value="{tid}"' in g)
check("can't pre-fill from someone else's certificate", "renewData" not in session("admin", ADMIN_PW).get(B + f"/generate?renew={tid}").text)
check("unknown tracking id: plain form", "renewData" not in u.get(B + "/generate?renew=nope").text)
r = u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr("lap2", "uma-laptop", "email:uma@example.test"))},
           data={"cert_type": "client", "validity_days": "90", "renews": tid})
serial = db(f"select serial_number from certificate_requests where id={lap_id}")
check("renewal request recorded with the old serial", f"renewing serial {serial}" in db("select summary from audit_events where action='certificate.requested' order by id desc limit 1"))
ad = a.get(B + f"/admin/certificate/{srv['id']}").text
check("admin certificate page has Renew", f"/admin/issue?renew={srv['id']}" in ad)
dl = a.get(B + f"/admin/certificate/{srv['id']}/download"); ch = a.get(B + f"/admin/certificate/{srv['id']}/download?format=chain")
check("admin downloads someone else's certificate (.crt and full chain)",
      dl.status_code == 200 and dl.text.count("BEGIN CERTIFICATE") == 1 and ch.status_code == 200 and ch.text.count("BEGIN CERTIFICATE") == 2
      and f"/admin/certificate/{srv['id']}/download" in ad, (dl.status_code, ch.status_code))
ig = a.get(B + f"/admin/issue?renew={srv['id']}").text
idata = json.loads(html.unescape(re.search(r'id="renewData">(.*?)</script>', ig, re.S).group(1)))
check("admin renewal pre-fill: server, both SANs, 180 days", idata["cert_type"] == "server" and idata["sans"] == ["DNS:api.example.test", "IP:10.9.8.7"] and idata["validity"] == 180, idata)
a.post(B + f"/admin/certificate/{srv['id']}/revoke", data={"revocation_reason": "Superseded", "admin_notes": ""})
check("revoked certificate: no renewal pre-fill", "renewData" not in a.get(B + f"/admin/issue?renew={srv['id']}").text)
check("bad renew id is harmless", a.get(B + "/admin/issue?renew=abc").status_code in (200, 422))

# ═══ CSV export ═══
a.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr("evil", "=HYPERLINK(\"http://evil.example\")"), "cert_type": "client",
       "requester_name": "@SUM(1+1)", "requester_email": "evil@example.test"})
r = a.get(B + "/admin/certificates.csv")
check("certificates.csv: CSV attachment with UTF-8 BOM", r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
      and "attachment; filename=\"certledger-certificates-" in r.headers["content-disposition"] and r.content.startswith(b"\xef\xbb\xbf"))
rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
check("header + one row per record", rows[0][:4] == ["ID", "Common name", "Type", "Status"] and len(rows) - 1 == int(db("select count(*) from certificate_requests")))
evil = [x for x in rows if "HYPERLINK" in x[1]][0]
check("formula cells neutralised (CSV injection)", evil[1].startswith("'=") and evil[6].startswith("'@"), evil[:7])
rows = list(csv.reader(io.StringIO(a.get(B + "/admin/certificates.csv?status=revoked").content.decode("utf-8-sig"))))
check("export follows the status filter", len(rows) == 2 and rows[1][3] == "revoked", rows)
rows = list(csv.reader(io.StringIO(a.get(B + "/admin/certificates.csv?search=uma").content.decode("utf-8-sig"))))
check("export follows the search", len(rows) == 3 and all("uma" in x[1] for x in rows[1:]))
check("bad status filter ignored (no error)", a.get(B + "/admin/certificates.csv?status=x'").status_code == 200)
rows = list(csv.reader(io.StringIO(a.get(B + "/admin/activity.csv?category=certificates").content.decode("utf-8-sig"))))
check("activity.csv follows the category", rows[0][0] == "When (UTC)" and len(rows) > 3 and all(x[6].startswith("certificate.") for x in rows[1:]))
check("users can't export", u.get(B + "/admin/certificates.csv", allow_redirects=False).status_code == 302
      and u.get(B + "/admin/activity.csv", allow_redirects=False).status_code == 302)

# ═══ In a real browser ═══
errs = []
with sync_playwright() as pw:
    b = pw.chromium.launch()
    ctx = b.new_context(ignore_https_errors=True, accept_downloads=True, viewport={"width": 1280, "height": 900})
    p = ctx.new_page(); p.on("pageerror", lambda e: errs.append(str(e)))
    p.goto(B + "/login"); p.fill("#login", "admin"); p.fill("#password", ADMIN_PW); p.click("#loginBtn"); p.wait_for_url("**/admin/dashboard")
    check("browser: sign-in works (token in the form)", True)
    # forms get the token from main.js
    p.goto(B + "/admin/users")
    check("browser: main.js adds the token to every POST form", p.evaluate("[...document.querySelectorAll('form[method=post]')].every(f => f.querySelector('input[name=csrf_token]'))"))
    # forged form from another origin
    evil = ctx.new_page()
    evil.set_content(f'<form id="f" method="post" action="{B}/admin/users/{uma_id}/toggle"></form>')
    before = db(f"select is_active from users where id={uma_id}")
    with evil.expect_navigation(): evil.evaluate("document.getElementById('f').submit()")
    check("browser: forged cross-site form does nothing", db(f"select is_active from users where id={uma_id}") == before, evil.url)
    evil.close()
    # issue page (fetch + JSON) with renewal pre-fill
    p.goto(B + "/admin/issue")
    p.fill("#iCn", "browser-client"); p.fill("#iName", "Browser Test"); p.fill("#iEmail", "browser@example.test")
    p.fill("#iP12Pass", "p12-pass-1234"); p.fill("#iP12Pass2", "p12-pass-1234")
    p.click("#issueBtn"); p.wait_for_selector("#issueSummary dd", timeout=60000)
    check("browser: Issue page works through fetch", db("select count(*) from certificate_requests where common_name='browser-client'") == "1")
    bid = db("select id from certificate_requests where common_name='browser-client'")
    p.goto(B + f"/admin/issue?renew={bid}")
    check("browser: issue form pre-filled for renewal", p.input_value("#iCn") == "browser-client" and p.input_value("#iName") == "Browser Test"
          and "Renewal of browser-client" in p.input_value("#iPurpose"))
    p.fill("#iP12Pass", "p12-pass-1234"); p.fill("#iP12Pass2", "p12-pass-1234")
    p.click("#issueBtn"); p.wait_for_selector("#issueSummary dd", timeout=60000)
    check("browser: renewal issued and recorded", "renewing serial" in db("select summary from audit_events where action='certificate.issued' order by id desc limit 1"))
    # CSV export button keeps the filter
    p.goto(B + "/admin/certificates?status=revoked")
    with p.expect_download() as dl: p.click("button:has-text('Export CSV')")
    rows = list(csv.reader(io.StringIO(open(dl.value.path(), encoding="utf-8-sig").read())))
    check("browser: Export CSV downloads the filtered list", len(rows) == 2 and rows[1][3] == "revoked", len(rows))
    p.goto(B + "/admin/activity"); p.fill("#q", "browser-client")
    with p.expect_download() as dl: p.click("button:has-text('Export CSV')")
    rows = list(csv.reader(io.StringIO(open(dl.value.path(), encoding="utf-8-sig").read())))
    check("browser: activity Export CSV follows the search", len(rows) >= 3 and all("browser-client" in ",".join(x) for x in rows[1:]))
    # user: generate page renewal → submit through fetch
    uc = b.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900})
    q = uc.new_page(); q.on("pageerror", lambda e: errs.append(str(e)))
    q.goto(B + "/login"); q.fill("#login", "uma"); q.fill("#password", "uma-own-password"); q.click("#loginBtn"); q.wait_for_url(B + "/")
    q.goto(B + "/status"); q.click(f"a[href='/generate?renew={tid}']"); q.wait_for_load_state()
    check("browser: Renew opens a pre-filled request", q.input_value("#cn") == "uma-laptop" and q.locator(".san-chip").count() == 1
          and q.is_checked("input[name=certType][value=client]") and q.input_value("#org") == "Example Org")
    q.screenshot(path=str(D / "browser" / "renew-generate.png"))
    q.click("#generateBtn"); q.wait_for_selector("#submitToCA", state="visible", timeout=60000)
    check("browser: validity carried over", q.input_value("#submitToCA select[name=validity_days]") == "90")
    q.click("#submitToCA button[type=submit]"); q.wait_for_timeout(2500)
    n = db("select count(*) from certificate_requests where common_name='uma-laptop'")
    check("browser: renewal request submitted through fetch (with token)", n == "3", n)
    b.close()
check("browser: no script errors", not errs, errs)
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
