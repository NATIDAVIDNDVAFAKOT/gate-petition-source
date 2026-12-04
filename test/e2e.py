"""Browser test of the whole site (needs: pip install playwright, and Chrome).
   Start the site (npm run dev), then:
   TEST_USER=... TEST_PASS=... python3 test/e2e.py http://localhost:8787 [screenshot-dir]
   On a fresh database the test goes through the first sign-in (connecting the authenticator app)
   in the browser. If the account already has an app connected, pass its secret as TEST_TOTP.
"""
import asyncio, base64, hashlib, hmac, os, struct, sys, time
from playwright.async_api import async_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8787"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
USER, PASS, SECRET = os.environ["TEST_USER"], os.environ["TEST_PASS"], os.environ.get("TEST_TOTP", "")
CHROME = os.environ.get("CHROME", "/usr/bin/google-chrome")
passed = 0

def ok(name, cond, extra=""):
    global passed
    if not cond:
        raise AssertionError(f"{name} {extra}")
    passed += 1
    print("  ok  " + name)

def totp(shift=0):
    if not SECRET:
        return "000000"
    key = base64.b32decode(SECRET + "=" * ((8 - len(SECRET) % 8) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + shift), hashlib.sha1).digest()
    o = mac[-1] & 15
    return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)

async def shot(page, name, full=False):
    if SHOTS:
        await page.screenshot(path=os.path.join(SHOTS, name), full_page=full)

async def draw(page):
    await page.locator("#sig").scroll_into_view_if_needed()
    box = await page.locator("#sig").bounding_box()
    await page.mouse.move(box["x"] + 50, box["y"] + 100)
    await page.mouse.down()
    for i in range(1, 46):
        await page.mouse.move(box["x"] + 50 + i * 5.5, box["y"] + 100 + (28 if i % 2 else -28) * (1 - i / 90))
    await page.mouse.up()

async def fill(page, building, apt, first, last, role, answer, tz="123456782", phone="050-1234567", reason=None, owner=None, sign=True, consent=True):
    await page.click(f"label:has(#building-{building})")
    await page.fill("#apt", str(apt)); await page.fill("#first", first); await page.fill("#last", last)
    await page.fill("#phone", phone); await page.fill("#tz", tz)
    await page.click(f"label:has(#role-{role})")
    group = "ownerAns" if role == "owner" else "tenantAns"
    await page.click(f"label:has(#{group}-{answer})")
    if owner is not None: await page.fill("#ownerName", owner)
    if reason is not None: await page.fill("#reason", reason)
    if sign: await draw(page)
    if consent: await page.check("#consent")

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        problems = []
        def watch(page):
            page.on("pageerror", lambda e: problems.append("pageerror: " + str(e)))
            page.on("console", lambda m: problems.append("console: " + m.text) if m.type == "error" else None)
            page.on("dialog", lambda d: problems.append("dialog opened: " + d.message))
            page.on("requestfailed", lambda r: problems.append("request failed: " + r.url))
            page.on("request", lambda r: problems.append("third-party request: " + r.url) if not r.url.startswith(BASE) and not r.url.startswith("blob:") and not r.url.startswith("data:") else None)

        # ---------------- resident on a phone ----------------
        phone = await browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, has_touch=True, locale="he-IL")
        page = await phone.new_page(); watch(page)
        await page.goto(BASE + "/"); await page.wait_for_timeout(600)
        ok("page is right-to-left Hebrew", await page.evaluate("document.documentElement.dir + document.documentElement.lang") == "rtlhe")
        ok("own fonts load", await page.evaluate("document.fonts.ready.then(() => document.fonts.check('17px Assistant') && document.fonts.check('26px \"Secular One\"'))"))
        ok("no sideways scrolling on a phone", await page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
        text = await page.inner_text("main")
        ok("residents see price, gate type and running costs", "150 עד 200 ₪" in text and "חד-פעמי" in text and "שער מתרומם" in text and "מתחלקים בין כל הדירות" in text)
        ok("residents see no counts of supporters or opponents", not any(w in text for w in ["בעד", "נגד", "חסרות", "מתוך"]))
        ok("residents' code field is hidden when no code is set", not await page.is_visible("#q-code"))
        await shot(page, "e1-sign-top.png")

        await page.click("#submit-btn")
        ok("empty form: all missing fields are flagged", await page.is_visible("#form-alert") and "לתיקון" in await page.inner_text("#form-alert"))
        ok("empty form: nine problems listed", await page.locator("#sign-form .err:not([hidden])").count() == 9, str(await page.locator("#sign-form .err:not([hidden])").count()))

        await page.reload(); await page.wait_for_timeout(400)
        await fill(page, 3, 12, "יוסי", "מזרחי", "owner", "yes", tz="123456789")
        await page.click("#submit-btn")
        ok("wrong ID check digit is caught", "תעודת הזהות" in await page.inner_text("#err-tz"))
        await page.fill("#tz", "123456782"); await page.fill("#apt", "37")
        await page.click("#submit-btn")
        ok("apartment that does not exist is caught", "1 עד 36" in await page.inner_text("#err-apt"), await page.inner_text("#err-apt"))
        await page.fill("#apt", "12")
        await page.click("#submit-btn"); await page.wait_for_selector("#done:not([hidden])", timeout=8000)
        ok("owner signs and sees the confirmation", "מזרחי" in await page.inner_text("#done-who") and "מאשר/ת" in await page.inner_text("#done-pill"))
        ok("form is emptied after sending", await page.evaluate("document.getElementById('tz').value === '' && document.getElementById('first').value === ''"))
        await shot(page, "e2-done.png")

        await page.click("#again-btn")
        await fill(page, 3, 12, "מישהו", "אחר", "owner", "no", reason="מנסה לחתום שוב")
        await page.click("#submit-btn"); await page.wait_for_selector("#err-apt:not([hidden])", timeout=8000)
        ok("second owner answer for the same apartment is refused with a clear message", "כבר התקבלה חתימת בעל/ת דירה עבור דירה 12 בבניין 3" in await page.inner_text("#err-apt"))

        xss = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>'
        await page.click("label:has(#role-tenant)"); await page.click("label:has(#tenantAns-no)")
        ok("tenant who refuses: owner name is optional, reason optional", await page.is_visible("#ownername-opt") and "לא חובה" in await page.inner_text("#reason-label"))
        await page.fill("#reason", xss)
        await page.click("#submit-btn"); await page.wait_for_selector("#done:not([hidden])", timeout=8000)
        ok("tenant of the same apartment can answer", "שוכר/ת" in await page.inner_text("#done-who") and "לא מוכן/ה לשלם" in await page.inner_text("#done-pill"))

        await page.click("#again-btn")
        await fill(page, 5, 7, "רחל", "לוי", "tenant", "yes", tz="039337423", sign=False)
        await page.click("#submit-btn")
        ok("tenant willing to pay must name the owner; missing signature is flagged", await page.is_visible("#err-ownerName") and await page.is_visible("#err-sig"))
        await page.fill("#ownerName", "ישראל ישראלי"); await draw(page)
        await page.click("#submit-btn"); await page.wait_for_selector("#done:not([hidden])", timeout=8000)
        ok("tenant willing to pay signs", "מוכן/ה לשלם" in await page.inner_text("#done-pill"))

        await page.click("#again-btn")
        await fill(page, 1, 3, "דוד", "כהן", "owner", "no", tz="39337423", reason='=HYPERLINK("http://evil.example","לחץ")')
        await page.click("#submit-btn"); await page.wait_for_selector("#done:not([hidden])", timeout=8000)
        ok("owner who refuses signs with a reason", "לא מאשר/ת" in await page.inner_text("#done-pill"))

        # the browser really enforces the policy: an injected inline script does not run
        probe = await phone.new_page()
        await probe.goto(BASE + "/")
        blocked = await probe.evaluate("""() => { const s = document.createElement('script'); s.textContent = 'window.__inline = 1'; document.body.appendChild(s);
            const i = document.createElement('img'); i.src = 'https://example.com/x.png'; document.body.appendChild(i); return window.__inline === undefined; }""")
        ok("content security policy blocks injected inline script", blocked)
        await probe.close()

        # ---------------- admin on a desktop ----------------
        desk = await browser.new_context(viewport={"width": 1200, "height": 900}, locale="he-IL", accept_downloads=True)
        ad = await desk.new_page(); watch(ad)
        await ad.goto(BASE + "/admin"); await ad.wait_for_selector("#login:not([hidden])", timeout=8000)
        ok("admin page asks for sign-in and shows no data", not await ad.is_visible("#dash") and await ad.locator("#a-rows tr").count() == 0)
        await ad.fill("#username", USER); await ad.fill("#password", "wrong-password"); await ad.fill("#otp", totp())
        await ad.click("#login-btn"); await ad.wait_for_selector("#err-login:not([hidden])")
        ok("wrong password is refused with a neutral message", "שגויים" in await ad.inner_text("#err-login"))
        problems[:] = [x for x in problems if "401" not in x]  # the browser logs the expected 401

        if not SECRET:
            # First sign-in: the password alone opens the "connect the authenticator app" panel.
            ok("before the first sign-in the panel is hidden and the hint is shown", not await ad.is_visible("#enroll") and await ad.is_visible("#otp-hint"))
            await ad.fill("#username", USER); await ad.fill("#password", PASS); await ad.fill("#otp", "")
            await ad.click("#login-btn"); await ad.wait_for_selector("#enroll:not([hidden])", timeout=8000)
            shown = (await ad.inner_text("#enroll-secret")).replace(" ", "").strip()
            href = await ad.get_attribute("#enroll-link", "href") or ""
            ok("first sign-in shows the authenticator secret and a link that opens the app",
               len(shown) == 32 and shown.isalnum() and href.startswith("otpauth://totp/") and ("secret=" + shown) in href, href)
            ok("the password stays in the form for the second step and no data is shown yet",
               await ad.input_value("#password") == PASS and not await ad.is_visible("#dash"))
            await shot(ad, "admin-first-sign-in.png", full=True)
            await ad.fill("#otp", "12"); await ad.click("#login-btn"); await ad.wait_for_selector("#err-login:not([hidden])")
            ok("a short code is caught before it is sent", "6 ספרות" in await ad.inner_text("#err-login"))
            globals()["SECRET"] = shown

        logged = False
        for shift in (0, 1, -1):
            await ad.fill("#username", USER); await ad.fill("#password", PASS); await ad.fill("#otp", totp(shift))
            await ad.click("#login-btn")
            try:
                await ad.wait_for_selector("#dash:not([hidden])", timeout=4000); logged = True; break
            except Exception:
                problems[:] = [x for x in problems if "401" not in x]
        ok("admin signs in with password and authenticator code", logged)
        cookies = [c for c in await desk.cookies() if "gate_sid" in c["name"]]
        ok("session cookie is HttpOnly and SameSite=Strict", len(cookies) == 1 and cookies[0]["httpOnly"] and cookies[0]["sameSite"] == "Strict")
        ok("script cannot read the session cookie", "gate_sid" not in await ad.evaluate("document.cookie"))

        tiles = [await ad.inner_text(s) for s in ("#a-yes", "#a-owner", "#a-no", "#a-pending")]
        # 3-12: owner yes (tenant's refusal does not override) -> for; 5-7: tenant yes only -> for; 1-3: owner no -> against
        ok("counts: owner's answer decides, tenant-only support is shown separately", tiles == ["2", "1", "1", "105"], str(tiles))
        ok("majority line for 108 apartments is 55", "מתוך 108 · רוב ב-55" in await ad.inner_text("#a-yes-s") and "חסרות 53" in await ad.inner_text("#a-status"))
        ok("all four answers are listed", await ad.locator("#a-rows > tr").count() == 4)
        ok("stored markup did not run and is shown as text", await ad.evaluate("window.__xss === undefined"))
        await shot(ad, "e3-admin.png")

        row = ad.locator("#a-rows > tr", has_text="יוסי")
        await row.locator("button").click()
        detail = ad.locator("#a-rows tr.detail")
        ok("ID number is masked until asked for", "•••••• 782" in await detail.inner_text() and "123456782" not in await detail.inner_text())
        await detail.get_by_text('הצגת ת"ז מלאה וחתימה').click()
        await ad.wait_for_selector("#a-rows tr.detail canvas", timeout=8000)
        ok("full ID number and signature appear on request", "123456782" in await ad.inner_text("#a-rows tr.detail"))
        ink = await ad.evaluate("""() => { const c = document.querySelector('#a-rows tr.detail canvas'); const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
            let n = 0; for (let i = 0; i < d.length; i += 4) if (d[i] < 120) n++; return n; }""")
        ok("the signature is drawn from the stored strokes", ink > 300, str(ink))
        await shot(ad, "e4-detail.png")
        await ad.locator("#a-rows > tr", has_text="יוסי").locator("button").first.click()

        await ad.select_option("#f-role", "tenant")
        ok("filter by role", await ad.locator("#a-rows > tr").count() == 2 and "מוצגות 2 מתוך 4" in await ad.inner_text("#a-count"))
        await ad.select_option("#f-role", "")
        await ad.fill("#f-q", "מזרחי")
        ok("search by name", await ad.locator("#a-rows > tr:not(.detail)").count() == 1)
        await ad.fill("#f-q", "")
        await ad.locator("#a-rows > tr", has_text="מישהו").locator("button").click()
        ok("markup typed by a resident is displayed literally", await ad.evaluate("document.querySelector('#a-rows').textContent.includes('<img src=x onerror=')") and await ad.locator("#a-rows img").count() == 0 and await ad.locator("#a-rows script").count() == 0)

        await ad.locator("#a-rows > tr", has_text="מישהו").locator("button").first.click()

        async with ad.expect_download() as dl:
            await ad.click("#csv-btn")
        d = await dl.value
        data = open(await d.path(), "rb").read()
        csv = data.decode("utf-8")
        ok("spreadsheet file downloads with a Hebrew-safe encoding mark", data[:3] == b"\xef\xbb\xbf" and d.suggested_filename.startswith("gate-signatures-") and d.suggested_filename.endswith(".csv"))
        ok("spreadsheet has every answer and keeps leading zeros of ID numbers", csv.count("\r\n") == 4 and '"=""123456782"""' in csv and '"=""039337423"""' in csv)
        ok("a cell that looks like a formula is neutralised", "\"'=HYPERLINK(" in csv and ',"=HYPERLINK' not in csv)

        await ad.click("#sheet-btn"); await ad.wait_for_selector("#sheet-view:not([hidden])", timeout=8000)
        sheet = await ad.inner_text("#sheet")
        ok("signature sheet lists only supporters, with ID numbers and signatures", await ad.locator("#sheet tbody tr").count() == 2 and await ad.locator("#sheet canvas").count() == 2 and "123456782" in sheet and "כהן" not in sheet)
        ok("signature sheet states what was signed", "2 חתימות מ-2 דירות, מתוך 108 דירות" in sheet)
        await shot(ad, "e5-sheet.png")
        await ad.click("#sheet-back")

        row = ad.locator("#a-rows > tr", has_text="כהן")
        await row.locator("button").click()
        await ad.get_by_text("מחיקת התשובה").click()
        ok("delete asks for confirmation first", await ad.locator("#a-rows > tr:not(.detail)").count() == 4 and await ad.get_by_text("כן, למחוק את התשובה").is_visible())
        await ad.get_by_text("כן, למחוק את התשובה").click()
        for _ in range(40):  # the site's policy forbids eval, so poll with a locator instead of wait_for_function
            if await ad.locator("#a-rows > tr:not(.detail)").count() == 3: break
            await ad.wait_for_timeout(200)
        ok("deleted answer disappears and the counts update", await ad.inner_text("#a-no") == "0" and await ad.inner_text("#a-pending") == "106")

        # ---------------- accounts: my password, users, roles ----------------
        def code_for(secret, shift=0):
            key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
            mac = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + shift), hashlib.sha1).digest()
            o = mac[-1] & 15
            return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)
        async def until(check, tries=40):
            for _ in range(tries):
                if await check(): return True
                await ad.wait_for_timeout(200)
            return False

        async def one_user_row(): return await ad.locator("#u-rows > tr").count() == 1
        ok("an admin sees the users card with their own account", await ad.is_visible("#users-card") and await until(one_user_row)
           and "החשבון שלך" in await ad.inner_text("#u-rows") and USER in await ad.inner_text("#u-rows"))
        ok("the password form shows which account it changes", await ad.input_value("#pw-user") == USER)

        await ad.fill("#u-name", "viewer.e2e"); await ad.click("#u-add")
        ok("adding a user without my password is stopped with an explanation", await ad.is_visible("#err-users") and "הסיסמה שלך" in await ad.inner_text("#err-users"))
        await ad.fill("#u-pass", "not-my-password"); await ad.click("#u-add"); await ad.wait_for_selector("#err-users:not([hidden])")
        async def wrong_pw_shown(): return "שגויה" in await ad.inner_text("#err-users")
        ok("a wrong password is refused and nothing is added", await until(wrong_pw_shown) and await ad.locator("#u-rows > tr").count() == 1)
        await ad.fill("#u-name", "Bad/Name"); await ad.fill("#u-pass", PASS); await ad.click("#u-add")
        ok("an invalid username is caught", "לא תקין" in await ad.inner_text("#err-users"))
        await ad.fill("#u-name", "Viewer E2E"); await ad.select_option("#u-role", "viewer"); await ad.fill("#u-initial", "1234"); await ad.fill("#u-pass", PASS); await ad.click("#u-add")
        ok("a starting password that is too short is caught", "קצרה" in await ad.inner_text("#err-users"))
        await ad.fill("#u-initial", "12345678"); await ad.click("#u-add")
        async def weak_initial(): return "חלשה" in await ad.inner_text("#err-users")
        ok("a starting password that is a pattern is refused by the server", await until(weak_initial) and await ad.locator("#u-rows > tr").count() == 1)
        temp = "shalom-" + str(int(time.time()) % 100000)
        await ad.fill("#u-initial", temp); await ad.fill("#u-pass", PASS); await ad.click("#u-add")
        await ad.wait_for_selector("#u-result:not([hidden])", timeout=8000)
        async def two_user_rows(): return await ad.locator("#u-rows > tr").count() == 2
        ok("adding a viewer with a name typed with a space and a chosen starting password", (await ad.inner_text("#u-temp")).strip() == temp and await until(two_user_rows)
           and "viewer.e2e" in await ad.inner_text("#u-result-text") and "צופה" in await ad.inner_text("#u-rows"))
        ok("the form is cleared after use", await ad.input_value("#u-pass") == "" and await ad.input_value("#u-name") == "" and await ad.input_value("#u-initial") == "")
        await shot(ad, "admin-users.png", full=True)

        # change my own password
        PASS2 = "e2e-new-password-" + str(int(time.time()))
        await ad.fill("#pw-current", PASS); await ad.fill("#pw-new", "short"); await ad.fill("#pw-again", "short"); await ad.click("#pw-btn")
        ok("a short new password is refused", "קצרה" in await ad.inner_text("#err-pw"))
        await ad.fill("#pw-new", PASS2); await ad.fill("#pw-again", PASS2 + "x"); await ad.click("#pw-btn")
        ok("two different entries of the new password are refused", "לא זהות" in await ad.inner_text("#err-pw"))
        await ad.fill("#pw-current", "wrong-current-pw"); await ad.fill("#pw-again", PASS2); await ad.click("#pw-btn")
        async def current_wrong(): return "הנוכחית שגויה" in await ad.inner_text("#err-pw")
        ok("a wrong current password is refused and the session stays open", await until(current_wrong) and await ad.is_visible("#dash"))
        await ad.fill("#pw-current", PASS); await ad.fill("#pw-new", "12345678901234"); await ad.fill("#pw-again", "12345678901234"); await ad.click("#pw-btn")
        async def weak_shown(): return "חלשה" in await ad.inner_text("#err-pw")
        ok("a password that is a run of digits is refused by the server", await until(weak_shown))
        await ad.fill("#pw-current", PASS); await ad.fill("#pw-new", PASS2); await ad.fill("#pw-again", PASS2); await ad.click("#pw-btn")
        async def changed(): return "הוחלפה" in await ad.inner_text("#ok-pw")
        ok("the password is changed and the fields are cleared", await until(changed) and await ad.input_value("#pw-new") == "" and not await ad.is_visible("#err-pw"))

        # the viewer signs in on another device
        vctx = await browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, locale="he-IL")
        vw = await vctx.new_page(); watch(vw)
        await vw.goto(BASE + "/admin"); await vw.wait_for_selector("#login:not([hidden])", timeout=8000)
        await vw.fill("#username", "Viewer E2E"); await vw.fill("#password", temp); await vw.click("#login-btn")
        await vw.wait_for_selector("#enroll:not([hidden])", timeout=8000)
        vsecret = (await vw.inner_text("#enroll-secret")).replace(" ", "").strip()
        for shift in (0, 1, -1):
            await vw.fill("#otp", code_for(vsecret, shift)); await vw.click("#login-btn")
            try: await vw.wait_for_selector("#must:not([hidden])", timeout=6000); break
            except Exception: pass
        ok("a new user connects their own app and is then asked to choose a password, before seeing anything",
           await vw.is_visible("#must") and not await vw.is_visible("#dash") and await vw.locator("#a-rows tr").count() == 0
           and await vw.input_value("#must-user") == "viewer.e2e" and await vw.input_value("#must-current") == temp)
        await shot(vw, "viewer-must-change.png", full=True)
        await vw.reload(); await vw.wait_for_selector("#must:not([hidden])", timeout=8000)
        ok("reloading does not get around it, and the starting password is not kept in the page", not await vw.is_visible("#dash") and await vw.input_value("#must-current") == "" and await vw.input_value("#must-user") == "viewer.e2e")
        VPASS = "tzofe-own-" + str(int(time.time()))
        await vw.fill("#must-current", temp); await vw.fill("#must-new", temp); await vw.fill("#must-again", temp); await vw.click("#must-btn")
        async def same_refused(): return "שונה" in await vw.inner_text("#err-must")
        for _ in range(40):
            if await same_refused(): break
            await vw.wait_for_timeout(200)
        ok("keeping the starting password is refused", await same_refused() and await vw.is_visible("#must"))
        await vw.fill("#must-new", "viewer-e2e-123"); await vw.fill("#must-again", "viewer-e2e-123"); await vw.click("#must-btn")
        async def name_refused(): return "חלשה" in await vw.inner_text("#err-must")
        for _ in range(40):
            if await name_refused(): break
            await vw.wait_for_timeout(200)
        ok("a password built from the username is refused", await name_refused())
        await vw.fill("#must-new", VPASS); await vw.fill("#must-again", VPASS); await vw.click("#must-btn")
        await vw.wait_for_selector("#dash:not([hidden])", timeout=8000)
        ok("after choosing a password the new user gets in", await vw.is_visible("#dash") and "(צופה)" in await vw.inner_text("#who") and not await vw.is_visible("#must"))
        ok("a viewer does not get the users card", not await vw.is_visible("#users-card") and await vw.locator("#u-rows > tr").count() == 0)
        await vw.locator("#a-rows > tr:not(.detail)").first.locator("button").click()
        ok("a viewer can open details but has no delete button", await vw.get_by_text('הצגת ת"ז מלאה וחתימה').is_visible() and await vw.get_by_text("מחיקת התשובה").count() == 0)
        ok("a viewer has no sideways scrolling on a phone", await vw.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
        await shot(vw, "viewer-phone.png", full=True)

        # the admin resets the viewer's app, then removes the viewer
        vrow = ad.locator("#u-rows > tr", has_text="viewer.e2e")
        await vrow.get_by_text("איפוס אימות").click()
        ok("resetting an app asks for confirmation first", await vrow.get_by_text("לאפס את אפליקציית האימות").is_visible())
        await ad.fill("#u-pass", PASS2); await vrow.get_by_role("button", name="כן").click()
        async def reset_noted(): return "אופסה" in await ad.inner_text("#u-note")
        ok("the app reset is confirmed", await until(reset_noted))
        await vw.click("#refresh-btn"); await vw.wait_for_selector("#login:not([hidden])", timeout=8000)
        ok("the viewer is signed out at once and no data stays on their screen", await vw.locator("#a-rows tr").count() == 0)
        vrow = ad.locator("#u-rows > tr", has_text="viewer.e2e")
        await vrow.get_by_text("הסרה").click(); await vrow.get_by_text("ביטול").click()
        ok("cancelling a removal changes nothing", await ad.locator("#u-rows > tr").count() == 2)
        vrow = ad.locator("#u-rows > tr", has_text="viewer.e2e")
        await vrow.get_by_text("הסרה").click(); await ad.fill("#u-pass", PASS2); await vrow.get_by_role("button", name="כן").click()
        ok("the removed user disappears from the list", await until(one_user_row) and "הוסר" in await ad.inner_text("#u-note"))
        await vw.fill("#username", "viewer.e2e"); await vw.fill("#password", VPASS); await vw.fill("#otp", ""); await vw.click("#login-btn")
        await vw.wait_for_selector("#err-login:not([hidden])", timeout=8000)
        ok("a removed user cannot sign in", not await vw.is_visible("#dash") and not await vw.is_visible("#enroll"))
        await vctx.close()

        await ad.click("#logout-btn"); await ad.wait_for_selector("#login:not([hidden])", timeout=8000)
        ok("after sign-out the account forms are empty too", await ad.input_value("#pw-user") == "" and await ad.locator("#u-rows > tr").count() == 0 and not await ad.is_visible("#u-result") and await ad.inner_text("#u-temp") == "" and not await ad.is_visible("#must"))
        ok("after sign-out no resident data is left in the page", await ad.locator("#a-rows tr").count() == 0 and "מזרחי" not in await ad.content())
        await ad.reload(); await ad.wait_for_selector("#login:not([hidden])", timeout=8000)
        ok("after sign-out the admin page asks for sign-in again", not await ad.is_visible("#dash"))
        problems[:] = [x for x in problems if "401" not in x]

        # the browser itself logs the 409 (duplicate apartment) and 401 (wrong password) replies this test provokes on purpose
        # ... and the 403 (wrong confirmation password) and 400 (weak password) replies of the accounts part
        problems[:] = [x for x in problems if not any(("status of " + c) in x for c in ("409", "401", "403", "400"))]
        ok("no script errors, blocked resources, dialogs or third-party requests", not problems, "\n" + "\n".join(problems))
        await browser.close()
    print(f"\n{passed} checks passed.")

asyncio.run(main())
