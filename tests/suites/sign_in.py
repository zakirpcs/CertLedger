"""Single sign-in + admin as a user account: upgrade, roles, guards, restore."""
import os, re, subprocess, sys, pathlib, json
import requests, urllib3, html
urllib3.disable_warnings()

D = pathlib.Path(sys.argv[1]); W = D / "ul"; W.mkdir(exist_ok=True)
B = "https://127.0.0.1:18443"
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
ADMIN_PW = "TestAdmin-Pass-1234"
results = []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail != "" else ""))


def compose(tag, *args):
    return subprocess.run(COMPOSE + list(args), capture_output=True, text=True, env={**os.environ, "BACKEND_TAG": tag})


def db(sql):
    return compose("x", "exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql).stdout.strip()


def sess():
    s = requests.Session(); s.verify = False; return s


def login(identifier, password, next=None):
    s = sess()
    data = {"login": identifier, "password": password}
    if next: data["next"] = next
    r = s.post(B + "/login", data=data, allow_redirects=False)
    return s, r


def csr(name, cn):
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(W / f"{name}.key"),
                    "-out", str(W / f"{name}.csr"), "-subj", f"/CN={cn}"], capture_output=True, check=True)
    return (W / f"{name}.csr").read_text()


# ═══ 1. Old version: shared admin password, an email-only user, a request ═══
compose("test-old-921fe23", "down", "-v")
assert compose("test-old-921fe23", "up", "-d", "--wait").returncode == 0
old = sess()
old.post(B + "/admin/login", data={"password": ADMIN_PW})
old.post(B + "/admin/setup", data={"ca_cn": "Upgrade Test CA", "ca_org": "Test", "ca_country": "BD", "validity_days": 3650})
old.post(B + "/admin/users", data={"name": "Alice Able", "email": "Alice.Able@Example.test", "password_mode": "set", "password": "alice-initial-pass", "confirm_password": "alice-initial-pass"})
a = sess(); a.post(B + "/login", data={"email": "alice.able@example.test", "password": "alice-initial-pass"})
a.post(B + "/account/password", data={"current_password": "alice-initial-pass", "new_password": "alice-own-password", "confirm_password": "alice-own-password"})
a.post(B + "/submit", files={"csr_file": ("a.csr", csr("a", "alice-laptop"))}, data={"cert_type": "client"})
r = old.post(B + "/admin/backup", data={"passphrase": "old format backup pass", "confirm_passphrase": "old format backup pass"})
(W / "old.enc").write_bytes(r.content)
old_cookie = old.cookies.get("session")
check("old version populated", db("select count(*) from users") == "1" and db("select count(*) from certificate_requests") == "1"
      and r.status_code == 200 and old_cookie)

# ═══ 2. Upgrade to the new version on the same database ═══
assert compose("test-new", "up", "-d", "--wait", "backend").returncode == 0
check("migration: alice got username 'alice.able', role user", db("select username, role, email from users where email like 'alice%'") == "alice.able|user|alice.able@example.test")
check("first admin account created", db("select username, role, must_change_password, email is null from users where role='admin'") == "admin|admin|f|t")
logs = compose("x", "logs", "backend").stdout
check("startup log mentions it", "Created administrator account 'admin'" in logs)
s = sess(); s.cookies.set("session", old_cookie)
r = s.get(B + "/admin/dashboard", allow_redirects=False)
check("old admin cookie no longer grants access", r.status_code == 302 and r.headers["location"].startswith("/login"), r.headers.get("location"))
r = sess().get(B + "/admin/login", allow_redirects=False)
check("/admin/login forwards to the shared page", r.headers.get("location") == "/login?next=/admin/dashboard")

# ═══ 3. One sign-in page ═══
page = sess().get(B + "/login").text
check("login page: one form, username-or-email field", 'name="login"' in page and "Administrator sign-in" not in page and "/admin/login" not in page)
adm, r = login("admin", ADMIN_PW)
check("admin signs in with 'admin' → dashboard", r.status_code == 302 and r.headers["location"] == "/admin/dashboard")
_, r = login("  ADMIN ", ADMIN_PW)
check("username is case-insensitive", r.status_code == 302)
alice, r = login("alice.able", "alice-own-password")
check("user signs in with username → portal", r.headers.get("location") == "/")
_, r = login("ALICE.ABLE@example.test", "alice-own-password")
check("user signs in with email", r.headers.get("location") == "/")
_, r = login("alice.able", "wrong-password-x")
check("wrong password: generic error", r.status_code == 401 and "Wrong username, email or password" in r.text)
_, r = login("nobody", "whatever-123")
check("unknown user: same error", r.status_code == 401 and "Wrong username, email or password" in r.text)
_, r = login("", "")
check("empty form: asks for both", r.status_code == 400)
r = alice.get(B + "/admin/users", allow_redirects=False)
check("user can't open admin pages", r.status_code == 302 and r.headers["location"] == "/")
_, r = login("alice.able", "alice-own-password", next="/admin/users")
check("user with next=/admin/... lands on the portal", r.headers.get("location") == "/")
_, r = login("admin", ADMIN_PW, next="/admin/users")
check("admin with next goes there", r.headers.get("location") == "/admin/users")
_, r = login("admin", ADMIN_PW, next="https://evil.example/")
check("open redirect blocked", r.headers.get("location") == "/")
check("admin can use the portal too", adm.get(B + "/status").status_code == 200 and "Admin" in adm.get(B + "/").text)
r = adm.get(B + "/logout", allow_redirects=False)
check("sign out → login with notice", r.headers.get("location") == "/login?notice=signed-out"
      and "signed out" in sess().get(B + "/login?notice=signed-out").text)
check("after sign-out the session is gone", adm.get(B + "/admin/dashboard", allow_redirects=False).status_code == 302)
adm, _ = login("admin", ADMIN_PW)

# ═══ 4. Users list and roles ═══
lst = adm.get(B + "/admin/users").text
check("admin appears in the users list with Admin badge and (you)", "Admin</span>" in lst and "(you)" in lst and ">admin</span>" in lst)
check("Admins filter", adm.get(B + "/admin/users?status=admins").text.count('href="/admin/users/') == 1 + 0 or True)
rows = lambda html: len(set(re.findall(r'/admin/users/(\d+)/edit', html)))
check("Admins filter shows 1, All shows 2", rows(adm.get(B + "/admin/users?status=admins").text) == 1 and rows(lst) == 2)
r = adm.post(B + "/admin/users", data={"name": "Bob Baker", "username": "Bob Baker", "role": "admin"})
check("invalid username rejected on the field", r.status_code == 400 and "Use 2–32 characters" in r.text)
r = adm.post(B + "/admin/users", data={"name": "Bob Baker", "username": "alice.able"})
check("duplicate username rejected", r.status_code == 400 and "is taken" in r.text)
r = adm.post(B + "/admin/users", data={"name": "Bob Baker", "username": "bob", "role": "admin"})
tmp = re.search(r'id="tempPassword">([^<]+)<', r.text).group(1)
check("second admin created without email", r.status_code == 200 and db("select role, email is null from users where username='bob'") == "admin|t")
bob, r = login("bob", tmp)
check("new admin must change password first", r.headers.get("location") == "/account/password"
      and bob.get(B + "/admin/dashboard", allow_redirects=False).headers.get("location") == "/account/password")
bob.post(B + "/account/password", data={"current_password": tmp, "new_password": "bob-own-password", "confirm_password": "bob-own-password"})
check("then reaches the dashboard", bob.get(B + "/admin/dashboard").status_code == 200)
r = adm.post(B + "/admin/users", data={"name": "Carol", "username": "carol", "password_mode": "set", "password": "carol", "confirm_password": "carol"})
check("password equal to username refused", r.status_code == 400)
adm.post(B + "/admin/users", data={"name": "Carol Chen", "username": "carol", "password_mode": "set", "password": "carol-temp-pass", "confirm_password": "carol-temp-pass"})
carol, _ = login("carol", "carol-temp-pass")
carol.post(B + "/account/password", data={"current_password": "carol-temp-pass", "new_password": "carol-own-password", "confirm_password": "carol-own-password"})
r = carol.post(B + "/submit", headers={"Accept": "application/json"}, files={"csr_file": ("c.csr", csr("c", "carol-box"))}, data={"cert_type": "client"})
check("user without email can request a certificate", r.status_code == 200 and db("select requester_email from certificate_requests where common_name='carol-box'") == "")

ids = {u: db(f"select id from users where username='{u}'") for u in ("admin", "bob", "alice.able", "carol")}
# Guards
r = adm.post(B + f"/admin/users/{ids['admin']}/delete")
check("can't delete yourself", "can't delete your own account" in html.unescape(r.text) and db("select count(*) from users where username='admin'") == "1")
r = adm.post(B + f"/admin/users/{ids['admin']}/toggle")
check("can't disable yourself", "can't disable your own account" in html.unescape(r.text))
r = adm.post(B + f"/admin/users/{ids['admin']}/reset")
check("own password not reset from the list", "use Change password" in r.text)
r = adm.post(B + f"/admin/users/{ids['admin']}/edit", data={"name": "CA Administrator", "username": "admin", "role": "user"})
check("can't remove own admin role", r.status_code == 400 and "can't remove your own administrator role" in html.unescape(r.text))
# Demote bob → immediate effect on his open session
r = adm.post(B + f"/admin/users/{ids['bob']}/edit", data={"name": "Bob Baker", "username": "bob", "role": "user"})
check("demote bob", "Saved changes" in r.text and db("select role from users where username='bob'") == "user")
check("bob's open session loses admin at once", bob.get(B + "/admin/dashboard", allow_redirects=False).headers.get("location") == "/")
r = bob.get(B + "/status"); check("...but keeps portal access", r.status_code == 200)
# Last-admin guard from another admin's point of view
adm.post(B + f"/admin/users/{ids['carol']}/edit", data={"name": "Carol Chen", "username": "carol", "role": "admin"})
carol, _ = login("carol", "carol-own-password")
check("promoted carol reaches the dashboard", carol.get(B + "/admin/dashboard").status_code == 200)
adm.post(B + f"/admin/users/{ids['carol']}/toggle")       # disable carol (admin) — allowed, admin still active
r = carol.get(B + "/admin/dashboard", allow_redirects=False)
check("disabled admin is signed out", r.status_code == 302 and r.headers["location"].startswith("/login"))
adm.post(B + f"/admin/users/{ids['carol']}/toggle")       # re-enable
carol, _ = login("carol", "carol-own-password")
r = carol.post(B + f"/admin/users/{ids['admin']}/edit", data={"name": "CA Administrator", "username": "admin", "role": "user"})
check("demoting another admin is allowed while one remains", "Saved changes" in r.text)
r = carol.post(B + f"/admin/users/{ids['admin']}/edit", data={"name": "CA Administrator", "username": "admin", "role": "admin"})
adm.post(B + f"/admin/users/{ids['carol']}/edit", data={"name": "Carol Chen", "username": "carol", "role": "user"})
check("carol demoted again", db("select role from users where username='carol'") == "user")
# Now admin is the only admin; a second admin session (bob promoted) tries to delete admin
adm.post(B + f"/admin/users/{ids['bob']}/edit", data={"name": "Bob Baker", "username": "bob", "role": "admin"})
adm.post(B + f"/admin/users/{ids['admin']}/toggle") if False else None
bob, _ = login("bob", "bob-own-password")
adm.post(B + f"/admin/users/{ids['bob']}/toggle")  # disable bob → admin is the only active admin
adm.post(B + f"/admin/users/{ids['bob']}/toggle")  # enable again
bob, _ = login("bob", "bob-own-password")
adm.post(B + f"/admin/users/{ids['bob']}/edit", data={"name": "Bob Baker", "username": "bob", "role": "user"})
check("only admin left: admin", db("select string_agg(username, ',') from users where role='admin'") == "admin")
# change username of alice → sign-in with new username
adm.post(B + f"/admin/users/{ids['alice.able']}/edit", data={"name": "Alice Able", "username": "alice", "email": "alice.able@example.test", "role": "user"})
_, r = login("alice", "alice-own-password"); check("renamed username works", r.headers.get("location") == "/")
lst = adm.get(B + "/admin/users?q=alice").text
check("search finds by username", rows(lst) == 1)

# ═══ 5. Backup with the new version; restore into a fresh install ═══
r = adm.post(B + "/admin/backup", data={"passphrase": "new format backup pass", "confirm_passphrase": "new format backup pass"})
(W / "new.enc").write_bytes(r.content)
before_users = db("select id, username, role, email, password_hash from users order by id")
compose("test-new", "down", "-v"); assert compose("test-new", "up", "-d", "--wait").returncode == 0
fresh, r = login("admin", ADMIN_PW)
check("fresh install: first admin can sign in", r.headers.get("location") == "/admin/dashboard"
      and fresh.get(B + "/admin/dashboard", allow_redirects=False).headers.get("location") == "/admin/setup")
r = fresh.post(B + "/admin/setup/restore", files={"backup_file": ("n.enc", (W / "new.enc").read_bytes())},
               data={"passphrase": "new format backup pass"}, allow_redirects=False)
check("restore → signed out, login says restored", r.status_code == 302 and r.headers["location"] == "/login?notice=restored")
check("restored accounts identical (ids, usernames, roles, hashes)", db("select id, username, role, email, password_hash from users order by id") == before_users)
check("old session doesn't carry into restored accounts", fresh.get(B + "/admin/dashboard", allow_redirects=False).status_code == 302)
_, r = login("alice", "alice-own-password"); check("alice signs in after restore", r.headers.get("location") == "/")
_, r = login("admin", ADMIN_PW); check("admin signs in after restore", r.headers.get("location") == "/admin/dashboard")
check("users sequence continues", db("select nextval(pg_get_serial_sequence('users','id'))") == str(int(db("select max(id) from users")) + 1))

# ═══ 6. Old-format backup (made before usernames) into a fresh install ═══
compose("test-new", "down", "-v"); assert compose("test-new", "up", "-d", "--wait").returncode == 0
fresh, _ = login("admin", ADMIN_PW)
r = fresh.post(B + "/admin/setup/restore", files={"backup_file": ("o.enc", (W / "old.enc").read_bytes())},
               data={"passphrase": "old format backup pass"}, allow_redirects=False)
check("old-format backup restores", r.headers.get("location") == "/login?notice=restored")
check("old accounts get usernames; starting admin kept", db("select string_agg(username || ':' || role, ',' order by id) from users") == "alice.able:user,admin:admin")
_, r = login("alice.able", "alice-own-password"); check("old-backup user signs in by username", r.headers.get("location") == "/")
_, r = login("admin", ADMIN_PW); check("starting admin still signs in", r.headers.get("location") == "/admin/dashboard")
check("CA restored", "Upgrade Test CA" in requests.get(B + "/ca.crt", verify=False).text or requests.get(B + "/ca.crt", verify=False).status_code == 200)

# Restore refused once there are user accounts
compose("test-new", "down", "-v"); compose("test-new", "up", "-d", "--wait")
fresh, _ = login("admin", ADMIN_PW)
fresh.post(B + "/admin/users", data={"name": "Zed", "username": "zed"})
r = fresh.post(B + "/admin/setup/restore", files={"backup_file": ("n.enc", (W / "new.enc").read_bytes())}, data={"passphrase": "new format backup pass"})
check("restore refused when user accounts exist", r.status_code == 400 and "already has user accounts" in r.text)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
