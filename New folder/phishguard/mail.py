"""Static, bounded email inspection. No markup rendering or attachment execution."""

from __future__ import annotations

import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser

from .signals import file_rules

MAX_MAIL = 256_000
MAX_PARTS = 40
_HEADER = re.compile(
    r"(?im)^(?:From|Reply-To|To|Subject|Content-Type|MIME-Version|Authentication-Results|Return-Path|Received|Delivered-To|DKIM-Signature|Message-ID|X-Original-To):[ \t]*"
)
_HTML = re.compile(r"<(?:html|body|p|a|form|input|div|table|br|head|script|style)(?:\s|/?>)", re.I)


def looks_like_email(text):
    return bool(_HEADER.match(text.lstrip()) or _HTML.search(text) or len(_HEADER.findall(text[:4096])) >= 2)


def _domain(value, parser):
    if not value or len(value) > 2048:
        return ""
    value = value.strip()
    p = parser.parse("https:" + value if value.startswith("//") else value)
    if p.valid and ("." in p.host or p.host_is_ip):
        return p.registered_domain
    return ""


class MailText(HTMLParser):
    def __init__(self, parser):
        super().__init__(convert_charrefs=True)
        self.parser = parser
        self.anchor = None
        self.parts, self.links, self.label = [], [], []
        self.keys = set()
        self.hidden = False

    def handle_starttag(self, tag, attrs):
        options = dict(attrs)
        if tag in ("script", "style"):
            self.hidden = True
        if tag in ("br", "p", "div", "tr", "td", "li", "a", "h1", "h2"):
            self.parts.append(" ")
        if tag == "input" and (options.get("type") or "").lower() == "password":
            self.keys.add("html_secret")
        if tag in ("form", "a", "area"):
            dest = (options.get("action" if tag == "form" else "href") or "").strip()
            if dest.startswith("//"):
                dest = "https:" + dest
            if dest and not dest.startswith(("#", "/", "mailto:", "tel:")):
                self.links.append(dest)
            if tag == "a":
                self.anchor = dest
                self.label = []

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)
            if self.anchor is not None:
                self.label.append(data)

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = False
        if tag == "a" and self.anchor is not None:
            shown = _domain("".join(self.label), self.parser)
            target = _domain(self.anchor, self.parser)
            if shown and target and shown != target:
                self.keys.add("anchor_mismatch")
            self.anchor = None
        if tag in ("a", "p", "div", "li", "tr", "td"):
            self.parts.append(" ")


def _address(header):
    name, address = parseaddr(str(header or ""))
    return name.casefold(), address.rpartition("@")[2].lower().rstrip(".")


def inspect_email(text, data, parser):
    if len(text) > MAX_MAIL:
        raise ValueError("Email is too large. Use a text sample up to 256,000 characters.")
    keys, content, links = set(), [], []
    limit = data.config.value("limit.max_message")
    if len(re.findall(r"(?im)^content-type:\s*(?:multipart/|message/)", text)) > MAX_PARTS:
        raise ValueError("Email structure too complex. Paste the message text instead.")
    if re.search(r"(?im)^(?:from|to|reply-to|subject):[^\n]{4096}", text):
        raise ValueError("An email header is too long. Paste the body instead.")
    try:
        if _HEADER.search(text):
            mail = Parser(policy=policy.default).parsestr(text)
            name, sender = _address(mail.get("From"))
            _, reply = _address(mail.get("Reply-To"))
            if sender and reply and _domain(sender, parser) != _domain(reply, parser):
                keys.add("reply_mismatch")
            for ref in data.trusted.snapshot():
                if (
                    sender
                    and ref.brand
                    and re.search(r"\b" + re.escape(ref.brand) + r"\b", name)
                    and sender != ref.domain
                    and not sender.endswith("." + ref.domain)
                ):
                    keys.add("display_brand")
            if any(
                re.search(r"\b(?:dmarc|dkim|spf)\s*=\s*(?:fail|softfail|permerror)\b", str(h), re.I)
                for h in mail.get_all("Authentication-Results", [])
            ):
                keys.add("auth_failure")
            if mail.get("Subject"):
                content.append(str(mail["Subject"]))
            for n, part in enumerate(mail.walk()):
                if n >= MAX_PARTS:
                    keys.add("mail_partial")
                    break
                name = part.get_filename()
                if name:
                    keys.update(file_rules(name))
                if part.is_multipart() or part.get_content_disposition() == "attachment":
                    continue
                if part.get_content_type() not in ("text/plain", "text/html"):
                    continue
                try:
                    payload = part.get_content()
                except (LookupError, ValueError, TypeError, KeyError):
                    keys.add("mail_partial")
                    continue
                if part.defects:
                    keys.add("mail_partial")
                content.append(payload)
        else:
            content.append(text)
        visible = []
        for part in content:
            if _HTML.search(part):
                html = MailText(parser)
                html.feed(part)
                html.close()
                keys.update(html.keys)
                links.extend(html.links)
                visible.append("".join(html.parts))
            else:
                visible.append(part)
        body = "\n".join(visible).strip()
        if not body:
            keys.add("mail_partial")
        if len(body) > limit:
            body = body[:limit]
            keys.add("mail_partial")
        return body or " ", links, keys
    except (
        ValueError,
        IndexError,
        TypeError,
        LookupError,
        RecursionError,
        AssertionError,
        UnicodeError,
        AttributeError,
    ):
        # Malformed MIME must never silently earn a clean bill of health.
        return text[:limit], [], {"mail_partial"}
