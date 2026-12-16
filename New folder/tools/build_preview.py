"""Bundle worked examples for a class presentation without a Python server.

Only synthetic inputs from samples.json are analyzed. The browser rendering
uses exactly the dashboard views and provides no interface for custom scans.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from phishguard.dashboard import WEB, analyze, configuration
from phishguard import DetectionData


def inline(name):
    media = "image/svg+xml" if name.endswith(".svg") else "font/woff"
    return "data:" + media + ";base64," + base64.b64encode((WEB / name).read_bytes()).decode("ascii")


def build(destination):
    data = DetectionData.load_from_directory(ROOT / "data", strict_config=True)
    cfg = configuration(data)
    reports = {}
    for sensitivity in ("standard", "high"):
        reports[sensitivity] = [
            analyze(data, dict(text=text, kind=kind, sensitivity=sensitivity)) for _, _, kind, text in cfg["samples"]
        ]
    bundle = json.dumps(dict(config=cfg, results=reports), ensure_ascii=True).replace("<", r"\u003c")
    css = (WEB / "app.css").read_text(encoding="utf-8")
    for font in ("bold.woff", "sans.woff"):
        css = css.replace(font, inline(font))
    script = (WEB / "app.js").read_text(encoding="utf-8")
    page = (WEB / "index.html").read_text(encoding="utf-8")
    page = re.sub(r'<meta\s+name="session"[^>]*>', "", page)
    page = re.sub(r'<link\s+rel="stylesheet"[^>]*>', lambda m: "<style>" + css + "</style>", page)
    page = re.sub(r'<script\s+src="/app.js"[^>]*></script>', "", page)
    page = page.replace(
        "</head>",
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'"></head>""",
    )
    for image in ("mark", "radar", "bank", "school", "parcel"):
        page = re.sub(r'"/?' + image + r'\.svg"', '"' + inline(image + ".svg") + '"', page)
    page = page.replace(
        "</body>", "<script>window.PHISHGUARD_LESSON=" + bundle + ";</script><script>" + script + "</script></body>"
    )
    assert "__TOKEN__" not in page and 'src="/app.js"' not in page
    destination.write_text(page, encoding="utf-8")
    print(f"Wrote {len(cfg['samples'])} examples in two profiles to {destination.name}")


if __name__ == "__main__":
    build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "PhishGuard-Classroom.html")
