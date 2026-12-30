"""Browser check for installed preview wheels. Uses only a temporary local operator."""

import os
from pathlib import Path
import tempfile
import threading

from playwright.sync_api import expect, sync_playwright
from depend_shirudo_op.application.options import Options
from depend_shirudo_op.interface.service import start


def check(browser, url, data, language, width):
    zh = language == "zh-TW"
    page = browser.new_page(locale=language, viewport={"width": width, "height": 845},
                            color_scheme="dark" if zh else "light")
    page.set_default_timeout(8000)
    errors = []
    page.on("pageerror", lambda error: errors.append(type(error).__name__))
    page.goto(url)
    assert page.request.get(url + "/api/state").status == 401
    field = page.locator('input[name="password"]')
    field.wait_for()
    names = {"zh-TW": "依賴鏈熱修復系統", "en-US": "Dependency Chain Hotfix System"}
    name = names[language]
    other = names["en-US" if zh else "zh-TW"]
    title = f"Dependa Shirudo · {name}"
    expect(page).to_have_title(title)
    assert page.locator(".login h1").inner_text() == name
    assert not page.locator(".style-switch, .appearance-settings").count()
    page.locator(".access img").evaluate("img => img.decode()")
    assert page.evaluate("document.documentElement.scrollWidth") <= width

    def login(token):
        page.locator('input[name=username]').fill('admin')
        field.fill(token)
        page.get_by_role("button", name="登入" if zh else "Sign in", exact=True).click()

    login((data / "report_token").read_text().strip())
    page.get_by_role("alert").wait_for()
    admin = (data / "admin_token").read_text().strip()
    login(admin)
    logout = page.get_by_role("button", name="登出" if zh else "Sign out", exact=True)
    def menu():
        if width <= 900:
            page.locator(".toggle-nav").click()
            expect(page.locator(".mobile-menu")).to_be_visible()

    def visit(name):
        menu()
        page.locator(f'.side-nav a[href="#/{name}"]').click()
        expect(page.locator(".page")).to_have_attribute("data-page", name)
        expect(page.locator(".mobile-menu")).not_to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth") <= width, (name, width)

    expect(page.locator(".hero-action")).to_be_disabled()
    with page.expect_response(url + "/api/dashboard/state") as refreshed:
        page.locator("button.refresh").click()
    snapshot = refreshed.value.json()
    assert not snapshot["scan"]["enabled"]
    assert snapshot["deployment"]["blocked"] == 0
    assert "replica" not in snapshot
    if width > 900:
        assert page.locator(".brand-sub").inner_text() == name
        page.locator(".toggle-nav").click()
        expect(page.locator(".workspace")).to_have_class("workspace collapsed")
        page.locator(".toggle-nav").click()
    else:
        menu()
        page.keyboard.press("Escape")
        expect(page.locator(".mobile-menu")).not_to_be_visible()
    assert page.locator(".wordmark:visible").inner_text() == "Dependa Shirudo"
    page.get_by_role("button", name="EN" if zh else "中文", exact=True).click()
    expect(page).to_have_title(f"Dependa Shirudo · {other}")
    if width > 900:
        assert page.locator(".brand-sub").inner_text() == other
    page.get_by_role("button", name="中文" if zh else "EN", exact=True).click()
    page.evaluate("document.fonts.ready.then(() => true)")
    actual = page.evaluate("document.documentElement.scrollWidth")
    assert actual <= width, (language, width, actual)
    assert not page.evaluate(
        "secret => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes(secret))", admin)
    assert admin not in page.url
    menu()
    page.get_by_role("button", name="說明" if zh else "Help", exact=True).click()
    help_card = page.get_by_role("dialog", name="說明中心" if zh else "Help center")
    expect(help_card).to_be_visible()
    box = help_card.bounding_box()
    assert abs(box["x"] + box["width"]/2 - width/2) < 2
    expect(help_card.locator("[data-slot=accordion-trigger]")).to_have_count(20)
    help_card.get_by_role("searchbox").fill("88%")
    help_card.locator(".hc-doc-link").first.click()
    for fraction in ("22/25", "22/37", "25/54"):
        expect(help_card.get_by_role("table")).to_contain_text(fraction)
    page.keyboard.press("Escape")
    expect(help_card).not_to_be_visible()
    visit("scans")
    visit("activity")
    visit("services")
    visit("adapters")
    visit("redteam")
    expect(page.get_by_role("checkbox")).not_to_be_checked()
    expect(page.locator(".rt-primary")).to_be_disabled()
    with page.expect_response(url + "/api/dashboard/state?replica=") as replica:
        visit("dependencies")
    assert replica.value.json()["replica"] is None
    page.locator('.section-tabs a[href="#/packages"]').click()
    expect(page.locator(".page")).to_have_attribute("data-page", "packages")
    visit("advisories")
    search = page.get_by_role("searchbox")
    search.fill("sample-package")
    visit("upatches")
    page.go_back()
    expect(search).to_have_value("sample-package")
    assert "sample-package" not in page.url
    visit("tools")
    expect(page.locator(".tool-editor")).to_be_visible()
    visit("settings")
    expect(page.locator(".drawer")).not_to_be_visible()
    choices = page.locator(".appearance-choices")
    if page.locator('html[data-appearance]').count():
        # The local artwork build lets the viewer choose without saving Operator settings.
        expect(choices.locator('[value=classic]')).to_be_checked()
        choices.locator("label").last.click()
        expect(page.locator("html")).to_have_attribute("data-appearance", "illustrated")
        page.reload()
        expect(choices.locator('[value=illustrated]')).to_be_checked()
        choices.locator('[value=illustrated]').press("ArrowLeft")
        expect(page.locator("html")).to_have_attribute("data-appearance", "classic")
    else:
        expect(choices).to_have_count(0)
    minutes = page.locator('input[name="observe_minutes"]')
    minutes.wait_for()
    assert minutes.input_value() == "15"             # the default observation period
    by = page.locator('select[name="promote_by"]')
    assert by.input_value() == "both" and page.locator('input[name="promote_calls"]').input_value() == "300"
    by.select_option("calls")
    assert minutes.count() == 0
    by.select_option("time")
    assert page.locator('input[name="promote_calls"]').count() == 0
    page.get_by_text("從沒被呼叫過的修補也會上線" if zh else "was never called goes live too").wait_for()
    by.select_option("both")
    form = page.locator("form.form")
    form.locator("select").first.select_option("openai")
    key_field = form.locator('input[type="password"]').first
    key_field.fill("placeholder")
    form.locator('input[inputmode="url"]').fill(f"https://example.invalid/{language}/{width}")
    assert key_field.input_value() == ""
    with page.expect_response(url + "/api/dashboard/settings") as saved:
        form.locator('button[type="submit"]').click()
    assert saved.value.status == 200 and saved.value.json()["settings"]["promote_after"] == 900
    page.reload()
    expect(page.locator(".page")).to_have_attribute("data-page", "settings")
    expect(field).not_to_be_visible()
    visit("advisories")
    expect(search).to_have_value("")
    menu()
    logout.click()
    field.wait_for()
    page.reload()
    field.wait_for()
    assert not errors, errors
    page.close()
    print(f"{language} {width}px: login, navigation, filters, token separation, refresh, settings, reload and logout OK")


def check_review(browser, url, op):
    """Check a replica link and a real publication with synthetic local data."""
    for pid in (1, 2):
        op.take_report({"host": "sample", "pid": pid, "service": "demo",
                        "packages": [{"name": f"lib-{pid}", "version": "1.0", "requires": []}]})
    status, _ = op.add_upatch({"id": "sample", "target": "demo:price",
                               "source": "def price(n):\n    return original(n)\n"})
    assert status == 200
    page = browser.new_page(locale="zh-TW", viewport={"width": 375, "height": 812})
    page.set_default_timeout(8000)
    page.goto(url)
    page.locator('input[name=username]').fill('admin')
    page.locator('input[name="password"]').fill(op.admin_token)
    page.get_by_role("button", name="登入", exact=True).click()
    page.locator('.stats a[href="#/services"]').click()
    with page.expect_response(url + "/api/dashboard/state?replica=sample-2"):
        page.locator(".copies button").nth(1).click()
    expect(page.locator(".filters select")).to_have_value("sample-2")
    page.get_by_role("button", name="全部", exact=True).click()
    expect(page.locator(".rp-tree")).to_contain_text("lib-2")
    page.go_back()
    expect(page.locator(".page")).to_have_attribute("data-page", "services")
    page.go_back()
    page.get_by_role("link", name="載入未確認 1").click()
    row = page.locator("#upatches tbody tr")
    expect(row).to_have_count(1)
    assert row.evaluate("el => el.scrollWidth <= el.clientWidth")
    row.get_by_role("button", name="撤回").click()
    with page.expect_response(url + "/api/dashboard/upatches/sample/withdraw") as response:
        page.get_by_role("alertdialog").get_by_role("button", name="撤回", exact=True).click()
    assert response.value.status == 200
    assert "generation" in response.value.request.post_data_json
    expect(row).to_have_count(0)
    page.close()
    print("Review filter, mobile actions, withdrawal and snapshot refresh OK")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "lab"
        os.environ["DEPEND_SHIRUDO_CLAUDE_BIN"] = str(data / "no-cli")
        op, server = start(Options(data=str(data), listen="127.0.0.1:0", no_scan=True))
        url = f"http://127.0.0.1:{server.server_port}"
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                for width in (320, 375, 768, 1300):
                    for language in ("en-US", "zh-TW"):
                        check(browser, url, data, language, width)
                check_review(browser, url, op)
                browser.close()
        finally:
            server.shutdown()
            worker.join()
            server.server_close()
            op.lock_file.close()


if __name__ == "__main__":
    main()
