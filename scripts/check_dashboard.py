"""Browser check for installed preview wheels. Uses only a temporary local operator."""

import os
from pathlib import Path
import tempfile
import threading

from playwright.sync_api import sync_playwright
from pyshirudo_op.application.options import Options
from pyshirudo_op.interface.service import start


def check(browser, url, data, language, width):
    zh = language == "zh-TW"
    page = browser.new_page(locale=language, viewport={"width": width, "height": 845},
                            color_scheme="dark" if zh else "light")
    page.set_default_timeout(8000)
    errors = []
    page.on("pageerror", lambda error: errors.append(type(error).__name__))
    page.goto(url)
    assert page.request.get(url + "/api/state").status == 401
    field = page.locator('input[name="admin"]')
    field.wait_for()
    assert page.evaluate("document.documentElement.scrollWidth") <= width

    def login(token):
        field.fill(token)
        page.get_by_role("button", name="登入" if zh else "Sign in", exact=True).click()

    login((data / "report_token").read_text().strip())
    page.get_by_role("alert").wait_for()
    admin = (data / "admin_token").read_text().strip()
    login(admin)
    logout = page.get_by_role("button", name="登出" if zh else "Sign out", exact=True)
    logout.wait_for()
    page.evaluate("document.fonts.ready.then(() => true)")
    actual = page.evaluate("document.documentElement.scrollWidth")
    assert actual <= width, (language, width, actual)
    assert not page.evaluate(
        "secret => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes(secret))", admin)
    assert admin not in page.url
    page.locator("nav.bar-nav > button").nth(1).click()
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
    with page.expect_response(url + "/api/settings") as saved:
        form.locator('button[type="submit"]').click()
    assert saved.value.status == 200 and saved.value.json()["settings"]["promote_after"] == 900
    page.reload()
    field.wait_for()
    login(admin)
    logout.click()
    field.wait_for()
    assert not errors, errors
    page.close()
    print(f"{language} {width}px: login, token separation, manual approval, reload and logout OK")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "lab"
        os.environ["PYSHIRUDO_CLAUDE_BIN"] = str(data / "no-cli")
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
                browser.close()
        finally:
            server.shutdown()
            worker.join()
            server.server_close()
            op.lock_file.close()


if __name__ == "__main__":
    main()
