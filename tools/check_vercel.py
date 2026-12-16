"""Run after npm run build. Playwright is optional for development."""

import json
import os
import subprocess
from playwright.sync_api import sync_playwright

from check_ui import ROOT, DetectionData, run
from phishguard.scanner_api import analyze


def parity(page, origin):
    # Once loaded the app must work with all network connections disabled.
    page.goto(origin)
    page.wait_for_selector("#scan:enabled", timeout=90000)
    page.context.set_offline(True)
    data = DetectionData.load_from_directory(ROOT / "data")
    dataset = json.loads((ROOT / "examples/evaluation.json").read_text(encoding="utf-8"))
    samples = [dict(text=x, kind="auto") for group in dataset.values() for x in group]
    samples += [
        dict(text=(ROOT / "examples/billing.eml").read_text(encoding="utf-8"), kind="email"),
        dict(text=(ROOT / "examples/inbox.txt").read_text(encoding="utf-8"), kind="batch"),
    ]
    checked = 0
    for mode in ("standard", "high"):
        for row in samples:
            payload = {**row, "sensitivity": mode}
            got = page.evaluate("payload=>window.PhishBrowser.scan(payload)", payload)
            want = analyze(data, payload)
            assert got == want, (mode, checked, got, want)
            checked += 1
    print(checked, "browser reports match native Python, including graphs, with network disabled.")


if __name__ == "__main__":
    proc = subprocess.Popen(
        ["node", "tools/serve-site.mjs"], cwd=ROOT, stdout=subprocess.PIPE, text=True, env={**os.environ, "PORT": "0"}
    )
    try:
        origin = proc.stdout.readline().strip().rstrip("/")
        assert origin.startswith("http://127.0.0.1:")
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
            ctx = browser.new_context()
            disallowed = []
            ctx.on(
                "request",
                lambda r: (
                    disallowed.append(r.method + " " + r.url)
                    if r.method != "GET"
                    or not r.url.startswith(origin + "/")
                    or "?" in r.url
                    or r.url.endswith(("/scan", "/config"))
                    else None
                ),
            )
            ctx.on("response", lambda r: disallowed.append(str(r.status) + " " + r.url) if r.status >= 400 else None)
            run(ctx.new_page(), origin)
            parity(ctx.new_page(), origin)
            assert not disallowed, disallowed
            browser.close()
            print("Only same-origin GET requests for assets were observed.")
    finally:
        proc.terminate()
        proc.wait()
