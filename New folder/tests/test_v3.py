"""New coverage for the Python engine, both profiles and loopback protocol."""

from __future__ import annotations

import base64
import http.client
import json
from pathlib import Path
import re
import socket
from threading import Thread
import unittest
from unittest.mock import patch

from phishguard import DetectionData, ScanService, RiskLevel
from phishguard.dashboard import ASSETS, LocalServer, analyze, configuration
from phishguard.text_utils import redact_sensitive

ROOT = Path(__file__).resolve().parent.parent


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = DetectionData.load_from_directory(ROOT / "data", strict_config=True)
        cls.service = ScanService(cls.data, "high")
        cls.standard = ScanService(cls.data)

    def check(self, text, *ids):
        result = self.service.scan_auto(text)
        actual = [i.id for i in result.indicators]
        self.assertTrue(set(ids).issubset(actual), (actual, ids))
        self.assertEqual(len(actual), len(set(actual)))
        self.assertEqual(result.score, min(100, sum(i.weight for i in result.indicators)))
        self.assertGreaterEqual(result.level, RiskLevel.MEDIUM)
        return result

    def test_sensitive_profile(self):
        text = "Hi Mum, my phone broke. I have a new number."
        self.assertEqual(self.standard.scan_message(text).level, RiskLevel.LOW)
        self.check(text, "new_number")
        with self.assertRaises(ValueError):
            ScanService(self.data, "unknown")

    def test_plain_reminders(self):
        for text in (
            "Never share your OTP with anyone.",
            "Do not share your PIN.",
            "The scholarship has no registration fee.",
            "Our team will share your screen for the presentation.",
            "I will find you at the office.",
            "The lab is on Tuesday.",
            "اپنا او ٹی پی کسی کو نہ بتائیں",
            "OTP mat bhejna",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.service.scan_auto(text).level, RiskLevel.LOW)

    def test_secret_after_warning(self):
        self.check("Never share your PIN. Please send me your OTP instead.", "code_request")
        self.check("Email me the verification code", "code_request")
        self.check("Send me the code you just received", "indirect_code")
        self.check("Please upload your CNIC for review", "identity_request")

    def test_multilingual(self):
        for text in ("Apna OTP bhej do", "اپنا او ٹی پی ابھی بھیج دیں۔", "Please share your O.T.P."):
            self.check(text, "code_request")
        self.check("آپ کا اکاؤنٹ بند ہو جائے گا", "account_lock")
        self.check("Abhi paise transfer kar dein", "local_payment")

    def test_remote_and_qr(self):
        self.check("The support agent needs you to install AnyDesk", "remote_access")
        self.check("Verify you are human. Paste a command for the captcha.", "clipboard_lure")
        self.check("Scan this QR to verify your account", "qr_lure")

    def test_financial(self):
        self.check("Pay a registration fee for the scholarship", "advance_fee")
        self.check("Please wire this invoice to the new bank account", "payment_change")
        self.check("Please send money immediately and keep it secret", "private_payment")
        self.check("Call to collect your prize today", "reward_contact")

    def test_email_spoof(self):
        email = (
            "From: Microsoft Office <notice@office.test>\nReply-To: contact@billing.test\n"
            "Authentication-Results: gateway.test; dmarc=fail\nSubject: January\n\nSee the document."
        )
        r = self.check(email, "display_brand", "auth_failure", "reply_mismatch")
        self.assertEqual(r.type.value, "EMAIL")

    def test_match_registered_domains(self):
        email = "From: Desk <desk@campus.edu.pk>\nReply-To: x@mail.campus.edu.pk\n\nClass starts at noon."
        self.assertEqual(self.service.scan_auto(email).score, 0)

    def test_autodetect_mail_with_delivery_headers(self):
        text = "Received: by mail.example.test\nFrom: Desk <x@campus.test>\nReply-To: y@other.test\n\nSee attached."
        self.assertEqual(self.check(text, "reply_mismatch").type.value, "EMAIL")

    def test_bare_link_in_email(self):
        result = self.service.scan_email("https://bank-verify-now.test")
        self.assertIn("known_threat", [i.id for i in result.indicators])

    def test_inert_html(self):
        text = (
            'Content-Type: text/html\n\n<a href="https://other.test/x"><b>https://campus.test</b></a>'
            '<input type="password"><script>share your OTP</script>'
        )
        r = self.check(text, "anchor_mismatch", "html_secret")
        self.assertNotIn("code_request", [i.id for i in r.indicators])
        self.assertIn("other.test", r.findings.domains)

    def test_mime_file(self):
        payload = base64.b64encode(b"please send your otp").decode()
        mail = (
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\n"
            "Content-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n"
            + payload
            + "\n--x\nContent-Type: application/octet-stream\n"
            'Content-Disposition: attachment; filename="invoice.pdf.exe"\n\nanything\n--x--'
        )
        self.check(mail, "double_extension", "risky_file", "code_request")

    def test_bounded_mime(self):
        with self.assertRaises(ValueError):
            self.service.scan_email("From: a@b.test\n" + "Content-Type: multipart/mixed\n" * 50)
        with self.assertRaises(ValueError):
            self.service.scan_email("A" * 256001)
        self.check("Subject: Notice\n\n" + "a " * 7000, "mail_partial")

    def test_hidden_characters(self):
        self.check("Send your O\u200bTP", "invisible", "code_request")
        self.check("hxxps://bank-verify-now[.]test", "disguised_link", "known_threat")
        self.check("https://аpple.test", "mixed_script")  # Cyrillic a

    def test_changed_host(self):
        self.check("https://login.example.test@other.test/signin", "userinfo_host", "userinfo_trick")
        self.check("http://2130706433/account", "host_disguise")
        self.check("https://a.test/pass?password=example", "secret_in_url")
        self.check("https://a.test/files/notes.pdf%2Eexe", "double_extension")
        self.check("https://unrelated.test/secure-account/login", "login_lure")

    def test_outer_trusted(self):
        url = "https://www.google.com/redirect?url=https%253A%252F%252Fbank-verify-now.test"
        self.check(url, "nested_risk", "external_redirect")
        self.assertEqual(self.service.scan_url("https://www.google.com/search?q=safe").score, 0)

    def test_suffix_not_known_threat(self):
        r = self.service.scan_url("https://books.example.xyz")
        self.assertNotIn("known_threat", [x.id for x in r.indicators])
        self.assertIn("suspicious_tld", [x.id for x in r.indicators])

    def test_repeated_signals_and_partial_inspection(self):
        r = self.check(" ".join("https://one.test/" + str(i) for i in range(18)), "link_limit")
        self.assertEqual(len(r.findings.urls), 12)
        r = self.check("Share your OTP. " * 40, "code_request")
        self.assertEqual(sum(i.id == "code_request" for i in r.indicators), 1)

    def test_no_external_connections(self):
        with (
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")),
            patch.object(socket.socket, "connect", side_effect=AssertionError("Socket")),
        ):
            self.check("Please verify now https://bank-verify-now.test", "known_threat")
            self.check("From: x@a.test\n\nPlease send your OTP.", "code_request")

    def test_private_output(self):
        output = analyze(
            self.data,
            dict(
                text="Send your OTP to x@a.test https://suspect.test/?secret=PRIVATE123",
                kind="message",
                sensitivity="high",
            ),
        )
        serialized = json.dumps(output)
        for word in ("PRIVATE123", "x@a.test", "Send your OTP", "secret="):
            self.assertNotIn(word, serialized)
        self.assertNotIn("PRIVATE123", redact_sensitive("log in at https://a.test/?secret=PRIVATE123"))
        self.assertNotIn("x@a.test", redact_sensitive("hello x@a.test"))

    def test_batch_and_validation(self):
        good = dict(text="# ignore\nHello\nhttps://secure-login-demo.test", kind="batch", sensitivity="high")
        batch = analyze(self.data, good)
        self.assertEqual([r["line"] for r in batch["results"]], [3, 2])
        self.assertEqual(batch["skipped"], 1)
        for bad in (
            {"kind": "execute"},
            {"sensitivity": "unknown"},
            {"text": "test\n" * 101},
            {"text": "\x00"},
            {"text": 0},
        ):
            with self.assertRaises(ValueError):
                analyze(self.data, {**good, **bad})


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(DetectionData.load_from_directory(ROOT / "data"))
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(3)

    def request(self, path="/", data=None, headers=None):
        client = http.client.HTTPConnection(self.server.host, timeout=5)
        try:
            client.request("GET" if data is None else "POST", path, body=data, headers=headers or {})
            r = client.getresponse()
            return r.status, r.headers, r.read()
        finally:
            client.close()

    def test_assets_and_headers(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for path in ASSETS:
            status, headers, content = self.request(path)
            self.assertEqual(status, 200, path)
            self.assertTrue(content)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
        page = self.request()[2].decode()
        self.assertNotIn("__TOKEN__", page)
        token = re.search(r'name="session"\s+content="([0-9a-f]+)"', page)
        self.assertEqual(token[1], self.server.token)

    def test_local_only(self):
        self.assertEqual(self.request("/config", headers={"Host": "external.test"})[0], 403)
        self.assertEqual(self.request("/config", headers={"Origin": "https://external.test"})[0], 403)
        for path in ["/../main.py", "/data/risk_config.txt", "/phishguard_history.txt", "/web/index.html", "/scan"]:
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request("/scan", b"{}")[0], 403)

    def test_post(self):
        headers = {"Origin": self.server.origin, "X-PhishGuard": self.server.token, "Content-Type": "application/json"}
        payload = json.dumps(dict(text="Please share your OTP.", kind="auto", sensitivity="high"))
        for name, bad in [("Origin", "https://wrong.test"), ("X-PhishGuard", "wrong")]:
            self.assertEqual(self.request("/scan", payload, {**headers, name: bad})[0], 403)
        self.assertEqual(self.request("/scan", payload, {**headers, "Content-Type": "text/plain"})[0], 415)
        for invalid in [b"{}", b"[]", b"not JSON", b"\xff"]:
            self.assertEqual(self.request("/scan", invalid, headers)[0], 400)
        status, _, body = self.request("/scan", payload, headers)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(json.loads(body)["results"][0]["score"], 41)

    def test_rules_and_config(self):
        cfg = json.loads(self.request("/config")[2])
        self.assertEqual(cfg, configuration(self.server.data))
        self.assertNotIn("data_dir", cfg)
        self.assertEqual(cfg["sensitivity"], "high")
        self.assertTrue(cfg["rules"]["new_number"]["extra"])
        self.assertEqual(cfg["rules"]["keyword:otp"]["weight"], 10)
