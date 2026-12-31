import os, re, subprocess, sys, pathlib
from playwright.sync_api import sync_playwright

D = pathlib.Path(sys.argv[1]); OUT = D / "browser"; OUT.mkdir(exist_ok=True)
B = "https://127.0.0.1:18443"
ENV = {**os.environ, "BACKEND_TAG": "test-new"}
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).resolve().parent.parent / "compose.yml")]
results, errs = [], []


def check(label, cond, detail=""):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"  [{detail}]" if detail else ""))


def db(sql):
    return subprocess.run(COMPOSE + ["exec", "-T", "database", "psql", "-U", "certledger", "-Atc", sql], capture_output=True, text=True, env=ENV).stdout.strip()


subprocess.run(COMPOSE + ["down", "-v"], capture_output=True, env=ENV)
assert subprocess.run(COMPOSE + ["up", "-d", "--wait"], capture_output=True, env=ENV).returncode == 0
import time; time.sleep(3)

with sync_playwright() as pw:
    b = pw.chromium.launch()
    p = b.new_context(ignore_https_errors=True, viewport={"width": 1400, "height": 950}).new_page()
    p.on("pageerror", lambda e: errs.append(str(e))); p.on("console", lambda m: m.type == "error" and "status of 400" not in m.text and errs.append(m.text))
    p.goto(B + "/login"); p.fill("#login", "admin"); p.fill("#password", "TestAdmin-Pass-1234"); p.press("#password", "Enter")
    p.wait_for_url("**/admin/**")
    p.goto(B + "/admin/setup"); p.fill('input[name="ca_cn"]', "UI Test CA"); p.fill('input[name="ca_org"]', "Test"); p.fill('input[name="ca_country"]', "BD"); p.click("form:not([action]) button[type=submit]")

    # Empty list
    p.goto(B + "/admin/users")
    check("list starts with just the admin", p.locator("tbody tr").count() == 1 and "(you)" in p.content())

    # Add-user dialog: validation
    def open_add():
        p.click("button:has-text('Add user')"); p.wait_for_selector("#addUserModal.show #fName")
    def focused(el_id):  # focus moves once the fade-in finishes (the page's CSP rules out wait_for_function)
        for _ in range(30):
            if p.evaluate("document.activeElement && document.activeElement.id") == el_id:
                return True
            p.wait_for_timeout(100)
        return False
    open_add()
    check("dialog opens on the users page with the cursor in Full name", p.url.endswith("/admin/users") and p.is_hidden("#setPasswordFields")
          and focused("fName"))
    p.screenshot(path=str(OUT / "user-form.png"))
    p.click("text=Cancel"); p.wait_for_selector("#addUserModal", state="hidden")
    check("Cancel closes the dialog", p.is_hidden("#addUserModal"))
    open_add()
    p.fill("#fName", "Dana Diaz")
    check("username suggested from the name", p.input_value("#fUser") == "dana.diaz")
    p.fill("#fName", ""); p.fill("#fUser", "")
    p.click("button:has-text('Create user')"); p.wait_for_selector("#addUserModal.show")
    check("empty submit: dialog reopens with name and username flagged", p.locator("#addUserModal .is-invalid").count() == 2 and "Enter the person" in p.content(), p.locator(".invalid-feedback").all_inner_texts())
    p.fill("#fName", "Dana Diaz"); p.fill("#fUser", "dana"); p.fill("#fEmail", "not-an-email"); p.fill("#fDept", "Network")
    p.click("label[for=fPwSet]")
    check("'set one myself' reveals password fields", p.is_visible("#fPass"))
    p.fill("#fPass", "short"); p.click("button:has-text('Create user')"); p.wait_for_selector("#addUserModal.show")
    check("bad email + short password flagged, values kept",
          p.locator("#fEmail.is-invalid").count() == 1 and p.locator("#fPass.is-invalid").count() == 1
          and p.input_value("#fName") == "Dana Diaz" and p.input_value("#fDept") == "Network" and p.is_visible("#fPass"))
    check("focus on the first bad field", focused("fEmail"))
    p.screenshot(path=str(OUT / "user-form-errors.png"))
    p.fill("#fEmail", "dana@example.test"); p.fill("#fPass", "dana-temp-pass-1"); p.fill("#fPass2", "different-pass-1")
    p.click("button:has-text('Create user')"); p.wait_for_selector("#addUserModal.show")
    check("mismatched passwords flagged", p.locator("#fPass2.is-invalid").count() == 1)
    p.fill("#fPass", "dana-temp-pass-1"); p.fill("#fPass2", "dana-temp-pass-1"); p.click("button:has-text('Create user')")
    p.wait_for_selector("#createdCard")
    check("created with own password: no password shown", "Account created for Dana Diaz" in p.content() and p.locator("#tempPassword").count() == 0
          and p.is_hidden("#addUserModal"))
    check("URL replaced so reload can't resubmit", p.url.endswith("/admin/users"))
    p.reload()
    check("reload shows the list, account created once", "everyone who can sign in" in p.content().lower() and db("select count(*) from users where email='dana@example.test'") == "1"
          and p.locator("#createdCard").count() == 0 and p.is_hidden("#addUserModal"))

    # Generated password
    for name, email, dept in (("Alice Able", "alice@example.test", "Platform"), ("Bob Baker", "bob@example.test", "Payments"), ("Carol Chen", "carol@example.test", "Platform")):
        open_add()
        p.fill("#fName", name); p.fill("#fUser", name.split()[0].lower()); p.fill("#fEmail", email); p.fill("#fDept", dept); p.click("button:has-text('Create user')")
        p.wait_for_selector("#createdCard")
    tmp = p.inner_text("#tempPassword")
    check("generated password shown once", re.fullmatch(r"(\w{4}-){3}\w{4}", tmp) is not None, tmp)
    check("new user is in the list", p.locator("a:has-text('Carol Chen')").count() >= 1)
    p.screenshot(path=str(OUT / "user-created.png"))
    open_add()
    check("dialog is empty again after creating", p.input_value("#fName") == "" and p.input_value("#fEmail") == "")
    p.fill("#fName", "Dup"); p.fill("#fUser", "dup"); p.fill("#fEmail", "ALICE@example.test"); p.click("button:has-text('Create user')")
    p.wait_for_selector("#addUserModal.show")
    check("duplicate email flagged on the field", "already exists" in p.inner_text("#fEmailErr"))
    p.click("text=Cancel"); p.wait_for_selector("#addUserModal", state="hidden")
    p.goto(B + "/admin/users/new"); p.wait_for_selector("#addUserModal.show #fName")
    check("old /admin/users/new link opens the dialog", p.url.endswith("/admin/users") and focused("fName"))
    p.keyboard.press("Escape"); p.wait_for_selector("#addUserModal", state="hidden")

    # Act on accounts
    import requests, urllib3; urllib3.disable_warnings()
    s = requests.Session(); s.verify = False
    s.post(B + "/login", data={"login": "carol", "password": tmp}); s.post(B + "/account/password", data={"current_password": tmp, "new_password": "carol-own-pass-1", "confirm_password": "carol-own-pass-1"})
    row = p.locator("tr", has_text="bob@example.test"); row.locator("[data-bs-toggle=dropdown]").click(); row.locator("button.dropdown-item", has_text="Disable").click()
    with p.expect_navigation(): p.click("#clConfirmOk")
    check("disable from the list", "disabled" in p.inner_text(".alert-success") and p.url.endswith("/admin/users"))
    p.goto(B + "/admin/users")
    rows = [r.replace("\t", " | ") for r in p.locator("tbody tr").all_inner_texts()]
    print("   list:", *rows, sep="\n     ")
    check("list shows all 5 (incl. admin) with states", len(rows) == 5 and any("Carol" in r and "active" in r.lower() for r in rows) and any("Bob" in r and "disabled" in r.lower() for r in rows))
    p.screenshot(path=str(OUT / "users-list.png"))

    # Filters and search
    def n(): return p.locator("tbody tr").count()
    p.click("[aria-label='Filter by status'] a:has-text('Invited')"); check("filter Invited", n() == 2, n())
    p.click("[aria-label='Filter by status'] a:has-text('Admins')"); check("filter Admins", n() == 1, n())
    p.click("[aria-label='Filter by status'] a:has-text('Disabled')"); check("filter Disabled", n() == 1 and "Bob" in p.inner_text("tbody"))
    p.click("[aria-label='Filter by status'] a:has-text('All')")
    p.fill('input[name="q"]', "platform"); p.press('input[name="q"]', "Enter"); check("search by department", n() == 2, n())
    p.click("[aria-label='Filter by status'] a:has-text('Active')"); check("search + filter combined", n() == 1 and "Carol" in p.inner_text("tbody"), p.url)
    p.fill('input[name="q"]', "nobody-here"); p.press('input[name="q"]', "Enter")
    check("no match message", "No users match" in p.content())
    p.goto(B + "/admin/users?q=" + "%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    check("search text is escaped", p.locator("script:has-text('alert(1)')").count() == 0)
    b.close()

subprocess.run(COMPOSE + ["down", "-v"], capture_output=True, env=ENV)
print("script errors:", errs or "none")
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
