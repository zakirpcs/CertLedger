"""Seed a CertLedger, then check every page at phone/tablet/desktop widths."""
import os, subprocess, sys, pathlib, json, time
import requests, urllib3
from playwright.sync_api import sync_playwright
urllib3.disable_warnings()

D = pathlib.Path(sys.argv[1]); W = D / "rs"; W.mkdir(exist_ok=True); OUT = D / "browser" / "responsive"; OUT.mkdir(parents=True, exist_ok=True)
B = "https://127.0.0.1:18443"
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
ENV = {**os.environ, "BACKEND_TAG": "test-new"}
ADMIN_PW = "TestAdmin-Pass-1234"


def db(sql):
    return subprocess.run(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql], capture_output=True, text=True, env=ENV).stdout.strip()


def csr(name, cn, san=None):
    a = ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"), "-out", str(W / f"{name}.csr"), "-subj", f"/CN={cn}/O=Example Org/OU=Platform Engineering"]
    if san: a += ["-addext", f"subjectAltName={san}"]
    subprocess.run(a, capture_output=True, check=True); return (W / f"{name}.csr").read_text()


if "--no-seed" not in sys.argv:
    subprocess.run(COMPOSE + ["down", "-v"], capture_output=True, env=ENV)
    assert subprocess.run(COMPOSE + ["up", "-d", "--wait"], capture_output=True, env=ENV).returncode == 0
    time.sleep(2)
    a = requests.Session(); a.verify = False
    a.post(B + "/login", data={"login": "admin", "password": ADMIN_PW})
    a.post(B + "/admin/setup", data={"ca_cn": "Example Corporation Internal Root CA", "ca_org": "Example Corporation", "ca_country": "BD", "validity_days": 3650})
    a.post(B + "/admin/users", data={"name": "Maximiliana Alexandrovna Featherstonehaugh-Wright", "username": "max.featherstone", "email": "maximiliana.featherstonehaugh-wright@example-corporation.test",
                                     "department": "Infrastructure & Platform Engineering", "password_mode": "set", "password": "user-temp-pass-1", "confirm_password": "user-temp-pass-1"})
    a.post(B + "/admin/users", data={"name": "Nadia Rahman", "username": "nadia", "role": "admin"})
    u = requests.Session(); u.verify = False
    u.post(B + "/login", data={"login": "max.featherstone", "password": "user-temp-pass-1"})
    u.post(B + "/account/password", data={"current_password": "user-temp-pass-1", "new_password": "user-own-pass-1", "confirm_password": "user-own-pass-1"})
    uid = db("select id from users where username='max.featherstone'")
    for i, (cn, typ, san) in enumerate([
        ("payments-gateway-api.internal.example-corporation.test", "server", "DNS:payments-gateway-api.internal.example-corporation.test,DNS:payments-gateway-api-v2.internal.example-corporation.test,IP:10.20.30.40"),
        ("reporting-batch-client-01", "client", None), ("old-laptop", "client", None), ("svc-mesh-node", "both", "DNS:mesh.example.test")]):
        r = a.post(B + "/admin/issue", headers={"Origin": B}, json={"csr_pem": csr(f"c{i}", cn, san), "cert_type": typ, "user_id": int(uid),
                   "requester_name": "Ops", "requester_email": "ops@example.test", "validity_days": 397})
    a.post(B + "/admin/certificate/3/revoke", data={"revocation_reason": "Key Compromise", "admin_notes": ""})
    for i in range(3):
        u.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("p.csr", csr(f"p{i}", f"pending-request-{i}.example.test", f"DNS:pending-request-{i}.example.test"))},
               data={"cert_type": "server", "purpose": "Internal dashboard for the operations team, reachable on the office network only."})
    print("seeded:", db("select status, count(*) from certificate_requests group by status order by 1"))

tracking = db("select tracking_id from certificate_requests where status='pending' limit 1")
ADMIN_PAGES = ["/admin/dashboard", "/admin/pending", "/admin/certificates", "/admin/certificate/1", "/admin/certificate/3", "/admin/issue",
               "/admin/users", "/admin/users?add=1", "/admin/users/2/edit", "/admin/ca-info", "/admin/backup", "/admin/activity", "/account/password", "/account/2fa", "/mtls", "/trust", "/guide"]
USER_PAGES = ["/", "/generate", "/submit", "/status", "/account/password", "/account/2fa", "/trust", "/mtls", "/guide"]
WIDTHS = {"phone": (375, 812), "tablet": (768, 1024), "desktop": (1280, 900)}

OVERFLOW_JS = """() => {
  const vw = document.documentElement.clientWidth, bad = [];
  if (document.documentElement.scrollWidth > vw + 1) {
    for (const el of document.querySelectorAll('body *')) {
      const r = el.getBoundingClientRect();
      if (r.width && r.right > vw + 1 && !el.closest('.table-responsive, pre, .cl-scroll-x, [data-allow-overflow]')
          && getComputedStyle(el).position !== 'fixed') {
        bad.push((el.tagName + '.' + [...el.classList].slice(0, 2).join('.')).slice(0, 60) + ' →' + Math.round(r.right - vw) + 'px');
      }
    }
  }
  return {scroll: document.documentElement.scrollWidth - vw, bad: [...new Set(bad)].slice(0, 6)};
}"""

problems, errs = [], []
with sync_playwright() as pw:
    b = pw.chromium.launch()
    for who, ident, pwd, pages in (("admin", "admin", ADMIN_PW, ADMIN_PAGES), ("user", "max.featherstone", "user-own-pass-1", USER_PAGES)):
        for wname, (w, h) in WIDTHS.items():
            ctx = b.new_context(ignore_https_errors=True, viewport={"width": w, "height": h}, is_mobile=(wname == "phone"), has_touch=(wname != "desktop"))
            p = ctx.new_page(); p.on("pageerror", lambda e: errs.append(str(e)))
            p.goto(B + "/login"); p.fill("#login", ident); p.fill("#password", pwd); p.click("#loginBtn"); p.wait_for_load_state()
            for path in pages:
                p.goto(B + path); p.wait_for_load_state("networkidle")
                res = p.evaluate(OVERFLOW_JS)
                if res["scroll"] > 1:
                    problems.append(f"{who:5} {wname:7} {path:24} scrolls sideways by {res['scroll']}px: {res['bad']}")
                name = f"{who}-{wname}-{path.strip('/').replace('/', '_') or 'home'}.png"
                if wname == "phone" or path in ("/admin/dashboard", "/admin/certificates", "/"):
                    p.screenshot(path=str(OUT / name), full_page=True)
            ctx.close()
    b.close()

print("\n".join(problems) or "No page scrolls sideways at 375, 768 or 1280 px.")
print("script errors:", errs or "none")
sys.exit(1 if problems or errs else 0)
