"""Optional browser smoke tests. Requires Playwright for development only."""

from __future__ import annotations
import os
import sys
import json
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from phishguard.dashboard import LocalServer
from phishguard import DetectionData


def run(page, address):
    page.set_default_timeout(4500)
    errors, outside = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "request", lambda request: outside.append(request.url) if not request.url.startswith(address + "/") else None
    )
    page.goto(address)
    page.wait_for_selector("#scan:enabled", timeout=90000)
    pick = page.locator

    def click(s):
        pick(s).click()

    def wait(s):
        page.wait_for_selector(s)

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    for w in [320, 390, 520, 740, 780, 1024, 1366]:
        page.set_viewport_size({"width": w, "height": 865})
        fits()
    click("#scan")
    wait("#error")
    click('[data-sample="0"]')
    wait("#out.CRITICAL")
    click(".fill button")
    wait("dialog[open] .domain")
    with page.expect_download() as incoming:
        click("#body .primary")
    payload = json.loads(Path(incoming.value.path()).read_text())
    assert "bank-verify-now" not in str(payload) and "details now" not in str(payload)
    assert payload["records"][0]["score"] == 100
    page.keyboard.press("Escape")
    click("#out .teal")
    wait("#graph svg")
    assert pick("#labSelect").input_value() == "1"
    click("#next")
    click("#next")
    assert pick("#visited span").all_text_contents() == ["0", "1", "3"]
    click("#dfs")
    click("#next")
    click("#next")
    assert pick("#visited span").all_text_contents() == ["0", "1", "2"]
    click("#back")
    click("#restart")
    assert pick("#back").is_disabled()
    for w in (320, 390, 768, 1366):
        page.set_viewport_size({"width": w, "height": 865})
        fits()
        expect(pick("#graph svg")).to_be_visible()
        assert pick("#graph").evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    click('[data-page="scanner"]')
    click("#more")
    click("#body .row:nth-child(8)")
    wait("#out.MEDIUM")
    click('[data-profile="standard"]')
    wait("#out.LOW")
    click('[data-profile="high"]')
    wait("#out.MEDIUM")
    click("#clear")
    pick("#file").set_input_files(ROOT / "examples/billing.eml")
    wait('[data-kind="email"][aria-pressed="true"]')
    page.keyboard.press("Control+Enter")
    wait("#out.CRITICAL")
    click(".fill button")
    assert "Hidden link destination" in pick("#body").inner_text()
    click("#close")
    click('[data-kind="batch"]')
    pick("#file").set_input_files(ROOT / "examples/inbox.txt")
    expect(pick("#text")).to_have_value((ROOT / "examples/inbox.txt").read_text(encoding="utf-8"))
    click("#scan")
    wait(".listing .row")
    assert pick(".listing .row").count() == 7
    click(".listing .row:first-child")
    wait("#modal[open] .report")
    click("#close")
    click('[data-page="history"]')
    wait("#records .row")
    pick("#level").select_option("CRITICAL")
    visible = pick("#records .row").all_inner_texts()
    assert len(visible) >= 2 and all("Critical risk" in x for x in visible)
    with page.expect_download() as history:
        click("#exportAll")
    html = Path(history.value.path()).read_text()
    assert sum(x["level"] == "CRITICAL" for x in json.loads(html)["records"]) == len(visible)
    assert "recipient@example.test" not in html and "campus.test" not in html
    click("#clearAll")
    click("#body .primary")
    wait("#records .empty")
    click('[data-page="rules"]')
    wait("#ruleList .row")
    pick("#search").fill("reply address")
    assert pick("#ruleList .row").count() == 1
    click("#theme")
    click('[data-page="scanner"]')
    wait("#editor")
    page.set_viewport_size({"width": 320, "height": 720})
    click('[data-kind="message"]')
    pick("#text").fill("Apna OTP abhi bhej dein.")
    click("#scan")
    wait("#out.HIGH")
    fits()
    click(".fill button")
    wait("#modal[open] .report")
    assert pick("#modal").evaluate("el=>el.scrollWidth<=el.clientWidth")
    click("#close")
    click("#privacy")
    wait("#modal[open]")
    click("#close")
    click('[data-page="history"]')
    wait("#records .row")
    fits()
    page.reload()
    page.wait_for_selector("#records .empty", timeout=90000)
    assert not errors and not outside, (errors, outside)
    print("UI checks passed, including download privacy, mobile layout and same-origin requests.")


if __name__ == "__main__":
    with LocalServer(DetectionData.load_from_directory(ROOT / "data")) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
        try:
            run(browser.new_page(), server.origin)
        finally:
            browser.close()
            server.shutdown()
