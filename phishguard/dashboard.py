"""Loopback-only UI. The scanner never fetches input URLs or sends telemetry."""

from __future__ import annotations

import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .scanner_api import WEB, analyze, configuration, report, catalogue, MAX_BATCH, KINDS
from .version import __version__

ASSETS = {
    "/": "text/html; charset=utf-8",
    "/app.js": "text/javascript; charset=utf-8",
    "/app.css": "text/css; charset=utf-8",
    "/sans.woff": "font/woff",
    "/bold.woff": "font/woff",
    "/mark.svg": "image/svg+xml",
    "/radar.svg": "image/svg+xml",
    "/bank.svg": "image/svg+xml",
    "/parcel.svg": "image/svg+xml",
    "/school.svg": "image/svg+xml",
}


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, data, port=0, sensitivity="high"):
        if not 0 <= port <= 65535:
            raise ValueError("Port must be between 0 and 65535.")
        self.data = data
        self.config = configuration(data, sensitivity)
        self.token = secrets.token_hex(24)
        self.slots = threading.BoundedSemaphore(2)
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.host


class Handler(BaseHTTPRequestHandler):
    server: LocalServer
    server_version = "PhishGuard"
    sys_version = ""
    timeout = 12

    def log_message(self, *args):
        pass  # do not log request paths or inputs

    def _reply(self, status, body, kind="application/json; charset=utf-8"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _valid(self):
        return (
            self.headers.get_all("Host") == [self.server.host]
            and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin")
            and self.headers.get("Origin", self.server.origin) == self.server.origin
        )

    def do_GET(self):
        if not self._valid():
            return self._reply(403, {"error": "Local access only."})
        if self.path == "/config":
            return self._reply(200, self.server.config)
        if self.path not in ASSETS:
            return self._reply(404, {"error": "Unknown resource."})
        asset = WEB / ("index.html" if self.path == "/" else self.path[1:])
        body = asset.read_bytes()
        if self.path == "/":
            body = body.replace(b"__TOKEN__", self.server.token.encode())
        self._reply(200, body, ASSETS[self.path])

    def do_POST(self):
        if (
            not self._valid()
            or self.headers.get("Origin") != self.server.origin
            or not secrets.compare_digest(self.headers.get("X-PhishGuard", "").encode(), self.server.token.encode())
        ):
            return self._reply(403, {"error": "Reopen the local dashboard and try again."})
        if self.path != "/scan":
            return self._reply(404, {"error": "Unknown endpoint."})
        if self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers:
            return self._reply(415, {"error": "Use JSON."})
        length = self.headers.get("Content-Length", "")
        if (
            len(self.headers.get_all("Content-Length", [])) != 1
            or not length.isascii()
            or not length.isdigit()
            or len(length) > 7
            or not 0 < int(length) <= 1_600_000
        ):
            return self._reply(413, {"error": "Input exceeds the local request limit."})
        if not self.server.slots.acquire(blocking=False):
            return self._reply(429, {"error": "Another scan is running. Try again shortly."})
        try:
            try:
                raw = json.loads(self.rfile.read(int(length)).decode("utf-8"))
                result = analyze(self.server.data, raw)
            except (json.JSONDecodeError, UnicodeError, RecursionError):
                return self._reply(400, {"error": "Unreadable input. Try a shorter plain text sample."})
            except ValueError as exc:
                return self._reply(400, {"error": str(exc)[:160]})
            except Exception:
                return self._reply(422, {"error": "Scan incomplete. Try a smaller excerpt or plain message."})
            self._reply(200, result)
        finally:
            self.server.slots.release()


def serve(data, *, port=0, launch=True, sensitivity="high"):
    with LocalServer(data, port, sensitivity) as server:
        address = server.origin + "/"
        print("PhishGuard " + __version__ + "  |  " + address, flush=True)
        print(
            "Open this local address in a browser on this computer. Keep this window open. Press Ctrl+C to stop.",
            flush=True,
        )
        if launch:
            try:
                webbrowser.open(address)
            except (OSError, webbrowser.Error):
                pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nDashboard stopped.")
    return 0
