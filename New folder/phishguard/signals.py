"""Bounded, deterministic checks shared by the CLI and the local dashboard.

Each identifier has one weight. Scores are points, never probabilities.
No matched text is interpolated into these explanations.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata
from urllib.parse import unquote

from .types import Indicator, IndicatorCategory as Category


@dataclass(frozen=True)
class Rule:
    title: str
    points: int
    explanation: str
    group: Category = Category.MESSAGE
    high_only: bool = False


D, U, M, E = Category.DOMAIN, Category.URL, Category.MESSAGE, Category.EMAIL
RULES = {
    "invisible": Rule(
        "Hidden characters",
        18,
        "Invisible formatting or direction controls may obscure the text. Some writing systems also use these characters.",
    ),
    "disguised_link": Rule(
        "Disguised link",
        10,
        "A modified URL was restored for inspection. Security trainers also format links this way.",
        U,
    ),
    "mixed_script": Rule(
        "Mixed alphabets",
        24,
        "A domain label combines Latin letters with Cyrillic or Greek characters. Check the spelling independently.",
        D,
    ),
    "unexpected_port": Rule(
        "Unusual port",
        10,
        "This web link specifies a port other than 80 or 443. This can also indicate a development server.",
        U,
        True,
    ),
    "plain_login": Rule(
        "Unencrypted sign-in",
        18,
        "An explicit HTTP link refers to login or payment data. Avoid entering sensitive information.",
        U,
    ),
    "secret_in_url": Rule(
        "Secret in a link",
        28,
        "A parameter appears to carry a password, login code or other secret. Avoid sharing this link.",
        U,
    ),
    "external_redirect": Rule(
        "Different destination",
        16,
        "A redirect parameter points to a different site. The outer domain alone cannot establish where you would end up.",
        U,
    ),
    "nested_risk": Rule(
        "Suspicious destination",
        43,
        "A nested destination resembles a trusted domain, uses misleading credentials or matches the local watchlist.",
        U,
    ),
    "host_disguise": Rule(
        "Ambiguous address",
        24,
        "The address uses unusual separators, an encoded host or an alternate numeric IP representation.",
        U,
    ),
    "userinfo_host": Rule(
        "Decoy domain", 27, "The text before @ looks like a domain but does not identify the destination.", U
    ),
    "active_link": Rule(
        "Active link type",
        45,
        "The link uses a script, embedded data, or local file scheme. Its content was not executed.",
        U,
    ),
    "risky_file": Rule(
        "Risky file type",
        30,
        "The name suggests a program, script, shortcut, disk image or macro-enabled document. Only the name was checked.",
        U,
    ),
    "double_extension": Rule(
        "Disguised file type",
        27,
        "A file looks like a document or picture but ends with a potentially executable file type.",
        U,
    ),
    "invalid_review": Rule(
        "Address needs review",
        14,
        "Some checks could not run on this address. Check the original text manually.",
        U,
        True,
    ),
    "login_lure": Rule(
        "Sign-in lure", 18, "An unfamiliar address combines multiple account, security or payment prompts.", U, True
    ),
    "code_request": Rule(
        "Secret requested",
        33,
        "Someone asks for a code, password, card security detail or recovery phrase. Keep authentication secrets private.",
    ),
    "identity_request": Rule(
        "Identity document request",
        41,
        "A request asks for personal ID or a copy of a document. Verify who is collecting it and why.",
    ),
    "advance_fee": Rule(
        "Upfront payment",
        39,
        "A job, scholarship, prize or refund involves a deposit or fee before you receive anything.",
    ),
    "remote_access": Rule(
        "Remote control request",
        45,
        "Someone asks to install remote support software or share control of a device. Verify the support channel first.",
    ),
    "clipboard_lure": Rule(
        "Fake verification prompt",
        51,
        "A verification or error prompt asks you to paste or run commands. Close the prompt and seek independent help.",
    ),
    "qr_lure": Rule(
        "QR or pairing request",
        27,
        "A request links a QR code or device pairing to sign-in, verification or payment. No QR image was decoded.",
    ),
    "payment_change": Rule(
        "Changed payment instructions",
        40,
        "A payment request involves new account details or a different payment destination. Confirm the change by calling a known number.",
    ),
    "private_payment": Rule(
        "Payment under pressure",
        33,
        "The sender combines a money request with secrecy, unusual urgency or a demand for a gift card.",
    ),
    "new_number": Rule(
        "Unverified new number",
        23,
        "A family or lost-phone story asks you to switch to another number. Check with the person through a known channel.",
        M,
        True,
    ),
    "link_pressure": Rule(
        "Pressure to follow a link",
        22,
        "An account, delivery or payment warning urges you to use a link. Open the official app independently.",
        M,
        True,
    ),
    "brand_mismatch": Rule(
        "Brand and link differ",
        23,
        "A familiar company is named alongside an account prompt, but none of the detected links belongs to its configured domain.",
        M,
        True,
    ),
    "local_payment": Rule(
        "Payment request",
        24,
        "The wording requests a money transfer in Urdu or Roman Urdu. Confirm the recipient independently.",
        M,
        True,
    ),
    "account_lock": Rule(
        "Account pressure",
        24,
        "The wording suggests account suspension, a closed wallet or a locked service. Check the account in the official app.",
        M,
        True,
    ),
    "indirect_code": Rule(
        "Possible login code request",
        41,
        "The sender asks to relay a recently received code or pairing credential. Verify independently.",
        M,
        True,
    ),
    "reward_contact": Rule(
        "Reward with a request", 24, "An unexpected reward is paired with a request to respond, claim or call.", M, True
    ),
    "shipping_lure": Rule(
        "Unresolved delivery",
        23,
        "A parcel problem is paired with a link. Check the order through the merchant you already know.",
        M,
        True,
    ),
    "urgent_short": Rule(
        "Concealed destination",
        14,
        "The link is shortened. High sensitivity asks you to review destinations that cannot be inspected offline.",
        U,
        True,
    ),
    "takeover_threat": Rule(
        "Account takeover threat",
        42,
        "The message threatens to compromise an account or device. Check recent activity in your official app.",
    ),
    "link_limit": Rule(
        "Partial link inspection",
        21,
        "More unique links were found than the configured limit. Review the remaining links separately.",
        U,
    ),
    "reply_mismatch": Rule(
        "Reply address differs",
        24,
        "The From and Reply-To domains differ. This can be legitimate for mailing lists or support services.",
        E,
    ),
    "display_brand": Rule(
        "Sender name mismatch",
        27,
        "The sender name references a configured brand, but the sender address is on another domain.",
        E,
    ),
    "auth_failure": Rule(
        "Reported authentication failure",
        24,
        "The supplied header reports an SPF, DKIM or DMARC failure. Headers can be forged. No independent authentication was performed.",
        E,
    ),
    "anchor_mismatch": Rule(
        "Hidden link destination",
        44,
        "The address displayed in an HTML link differs from its actual destination domain.",
        E,
    ),
    "html_secret": Rule(
        "Password field in email",
        43,
        "The supplied markup contains a password input. No form was loaded or submitted.",
        E,
    ),
    "mail_partial": Rule(
        "Incomplete email inspection",
        21,
        "Some message structure or text could not be processed. Verify the original with a trusted person.",
        E,
    ),
}


def signal(key, data):
    rule = RULES[key]
    return Indicator(key, rule.explanation, data.config.weight("weight." + key), rule.group)


_HIDDEN = re.compile("[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_JOIN = re.compile(r"(?<=[a-zA-Z0-9])[\u200c\u200d](?=[a-zA-Z0-9])")
_DOT = re.compile(r"(?<=\w)(?:\[\.\]|\(\.\)|\[dot\])(?=\w)", re.I)
_SCHEME = re.compile(r"\bhxxp(s?)(?:\[:\]|:)(?=//)", re.I)
_ACTIVE = re.compile(r"^\s*(?:javascript|vbscript|data|file):", re.I)
_EXT = r"(?:exe|scr|msi|bat|cmd|com|hta|vbs|js|jse|ps1|jar|apk|lnk|iso|img|docm|xlsm|pptm|xll|chm)"
_DOC = r"(?:pdf|txt|jpg|jpeg|png|docx?|xlsx?|pptx?|csv)"
_FILE = re.compile(r"\." + _EXT + r"[\s.]*$", re.I)
_DOUBLE = re.compile(r"\." + _DOC + r"[ .]*\." + _EXT + r"[\s.]*$", re.I)
_REDIRECT = {
    "url",
    "redirect",
    "redirect_uri",
    "redirecturl",
    "next",
    "return",
    "returnurl",
    "goto",
    "dest",
    "destination",
    "continue",
    "link",
    "target",
    "redir",
    "return_to",
    "redirect_url",
    "u",
    "r",
}
_ACCOUNT = re.compile(
    r"\b(?:login|signin|sign-in|password|billing|verify|wallet|checkout|payment|otp|account|secure|unlock)\b", re.I
)


def normalise(text):
    """Restore a few common display forms without making links clickable."""
    clean = _JOIN.sub("", _HIDDEN.sub("", text))
    keys = {"invisible"} if clean != text else set()
    clean = unicodedata.normalize("NFKC", clean).translate(str.maketrans({"。": ".", "｡": "."}))
    restored = _DOT.sub(".", _SCHEME.sub(r"http\1:", clean))
    if restored != clean:
        keys.add("disguised_link")
    return restored, keys


def file_rules(filename):
    name = unquote(filename).rsplit("/", 1)[-1][:512]
    keys = set()
    if _FILE.search(name):
        keys.add("risky_file")
    if _DOUBLE.search(name):
        keys.add("double_extension")
    return keys


def _unicode_host(host):
    try:
        return host.encode("ascii").decode("idna")
    except (ValueError, UnicodeError):
        return host


def url_rules(url, analyzer, high):
    p = url.parsed
    keys = set()
    if _ACTIVE.match(p.original):
        keys.add("active_link")
    authority = re.sub(r"^[a-zA-Z][\w+.-]*://", "", p.original.strip()).split("/", 1)[0].split("?")[0].split("#")[0]
    if "\\" in authority or "%" in authority.rsplit("@", 1)[-1]:
        keys.add("host_disguise")
    if not p.valid:
        if high:
            keys.add("invalid_review")
        return keys
    if not p.host_is_ip and re.fullmatch(r"(?:0x[a-f0-9]+|\d+)(?:\.(?:0x[a-f0-9]+|\d+)){0,3}", p.host):
        keys.add("host_disguise")
    if "." in p.userinfo:
        keys.add("userinfo_host")
    for label in _unicode_host(p.host).split("."):
        if re.search("[a-zA-Z]", label) and re.search("[\u0370-\u03ff\u0400-\u052f]", label):
            keys.add("mixed_script")
    if high and p.port not in {-1, 80, 443}:
        keys.add("unexpected_port")
    if high and analyzer.data.url_shorteners.contains(p.registered_domain):
        keys.add("urgent_short")
    path = unquote(p.path)
    keys.update(file_rules(p.path))
    if p.had_scheme and p.scheme == "http" and _ACCOUNT.search(path):
        keys.add("plain_login")
    if (
        high
        and not analyzer.data.trusted.is_trusted_host(p.host)
        and len(set(_ACCOUNT.findall((p.host + " " + path).lower()))) >= 2
    ):
        keys.add("login_lure")
    # Inspect only parameter values, never fetch or recursively follow a destination.
    for pair in re.split("[&;]", p.query + "&" + p.fragment):
        name, _, value = pair.partition("=")
        name = unquote(name).lower()
        if name in {"password", "passwd", "otp", "pin", "cvv", "passcode", "private_key"} and value:
            keys.add("secret_in_url")
        if name not in _REDIRECT or not value:
            continue
        hop = unquote(unquote(value)).strip()
        if _ACTIVE.match(hop):
            keys.add("active_link")
        if hop.startswith("//"):
            hop = "https:" + hop
        if not hop.lower().startswith(("http://", "https://")):
            continue
        target = analyzer.parser.parse(hop)
        if target.valid and target.registered_domain != p.registered_domain:
            keys.add("external_redirect")
            if (
                target.userinfo
                or analyzer.data.threats.find_for_host(target.host)
                or analyzer.domain.find_impersonation(target)
            ):
                keys.add("nested_risk")
            keys.update(file_rules(target.path))
    return keys


# Limit word ranges so a warning in one sentence cannot suppress the next one.
_NEG = re.compile(
    r"\b(?:never|do not|don't|dont|won't|will not|must not|cannot|should not|shouldn't|avoid|no one will|we never)\s+(?:ever\s+|ask (?:you )?to\s+)?$"
)
_SECRET = r"(?:otp|o t p|pin|pass(?:word|code)|cvv|verification code|security code|login code|2fa code|one[ -]time (?:code|password)|seed phrase|recovery phrase|backup code|card number)"
_ASK = r"(?:send|share|forward|provide|reply with|tell|give|confirm|submit|read out|text|enter|reveal|disclose|type|paste|email)"
_REQUEST = re.compile(r"\b" + _ASK + r"\b(?: [\w-]+){0,5} " + _SECRET + r"\b")
_SAFETY_TIP = re.compile(
    r"\b(?:never|don't|do not|dont|avoid|will never|won't|will not|should not) (?:ever )?(?:ask (?:you )?to )?"
    + _ASK
    + r"\b(?: [\w-]+){0,5} "
    + _SECRET
    + r"\b"
)
_LOCAL = re.compile(
    r"\b(?:otp|pin|password|code|cnic|او ٹی پی|اوٹی پی|پن|کوڈ|پاس ورڈ|شناختی کارڈ)\b.{0,30}?(?:bhej|btao|batao|batain|bataen|bta den|share kar|send kar|بتائیں|بھیج|شیئر کر|دے دیں)"
)
_ID = re.compile(
    r"\b(?:provide|upload|send|share|submit|verify)\b(?: [\w-]+){0,6} (?:cnic|passport|national id|id card|identity card)\b"
)


def wording(text, high):
    """Return phrase-scanning text and extra context indicators."""
    clean = text.casefold().replace("’", "'")
    flat = re.sub(r"[\t ]+", " ", clean)
    flat = re.sub(r"\bo[ .-]*t[ .-]*p\b", "otp", flat)
    keys = set()
    if any(not _NEG.search(flat[max(0, m.start() - 45) : m.start()]) for m in _REQUEST.finditer(flat)):
        keys.add("code_request")
    if any(not _NEG.search(flat[max(0, m.start() - 45) : m.start()]) for m in _ID.finditer(flat)):
        keys.add("identity_request")
    for found in _LOCAL.finditer(flat):
        span = flat[max(0, found.start() - 18) : found.end() + 12]
        if not re.search(r"\b(?:mat|nahi|nahin|na|نہ|مت|نہیں)\b", span):
            keys.add("identity_request" if found[0].startswith(("cnic", "شناختی")) else "code_request")

    def has(pattern):
        return bool(re.search(pattern, flat))

    fees = re.sub(
        r"\b(?:no|without (?:a )?|zero|waived|no need to pay a)\s*(?:registration fee|deposit|processing fee|upfront fee|activation fee|advance fee)\b",
        " ",
        flat,
    )
    if has(
        r"\b(job|vacancy|hiring|salary|scholarship|prize|lottery|refund|commission|earnings|tasks?|وظیفہ|نوکری)\b"
    ) and re.search(
        r"\b(deposit|registration fee|processing fee|advance fee|activation fee|top up|recharge|pay first|upfront|فیس|fees jama)\b",
        fees,
    ):
        keys.add("advance_fee")
    if (
        has(r"\b(anydesk|teamviewer|quick assist|remote access|screen control)\b")
        or (has(r"\b(screen sharing|your screen)\b") and has(r"\b(bank|payment|wallet|support agent|otp|refund)\b"))
    ) and has(r"\b(install|download|give|enable|allow|grant|share|start|connect)\b"):
        keys.add("remote_access")
    if (
        has(r"\b(captcha|verify|human|robot|verification|browser error)\b")
        and has(r"\b(paste|clipboard|powershell|terminal|command prompt|win\s*\+\s*r)\b")
        and has(r"\b(run|paste|press|execute|open)\b")
    ):
        keys.add("clipboard_lure")
    if has(r"\b(qr|pairing code|link a device|linked devices)\b") and has(
        r"\b(verify|pay|payment|sign in|login|unlock|authenticate|account|whatsapp)\b"
    ):
        keys.add("qr_lure")
    if has(
        r"\b(new|updated|changed|change|different|revised)\s+(?:bank |payment )?(account|bank details|iban|routing number|payment details|beneficiary|details)\b"
    ) and has(r"\b(wire|invoice|pay|transfer|payment|funds|salary|payroll|remit)\b"):
        keys.add("payment_change")
    if has(r"\b(gift cards?|transfer|wire|send (?:me |us )?money|pay|bitcoin|usdt|deposit)\b") and has(
        r"\b(urgent|immediately|secret|urgently|right now|don'?t tell|do not tell|between us|confidential|codes?|asap)\b"
    ):
        keys.add("private_payment")
    if has(r"\bi (?:will|am going to) (?:hack|steal|take over) your (?:account|phone|email|computer|whatsapp)\b"):
        keys.add("takeover_threat")
    if re.search(r"\b(?:open|download|install|run|attachment|attached|file)\b", flat):
        for token in flat.split():
            file = token.rstrip(".,;!?")
            if "." in file and "://" not in file and not file.endswith(".com"):
                keys.update(file_rules(file))
    if high:
        if has(
            r"\b(?:account|wallet|card|mailbox|sim|service|اکاؤنٹ|سم)\b.{0,28}\b(?:locked|blocked|suspended|disabled|deactivated|restricted|بند|block ho)\b"
        ):
            keys.add("account_lock")
        if (
            "code_request" not in keys
            and re.search(
                r"\b(?:send|tell|share|forward|read|confirm|give)\b.{0,26}\b(?:pairing code|code (?:you|i|we|sent|from)|code that|code on your|six.digit code|6.digit code)\b",
                _SAFETY_TIP.sub(" ", flat),
            )
            and not has(r"\b(?:never|don.t|do not)\s+(?:share|send|give|tell|forward)\b")
        ):
            keys.add("indirect_code")
        if has(r"\b(?:prize|you won|lottery|reward|winner|gift voucher)\b") and has(
            r"\b(?:call|claim|reply|click|respond|collect)\b"
        ):
            keys.add("reward_contact")
        if has(r"\b(new|different|another) (?:phone |mobile )?number\b") and has(
            r"\b(mum|dad|mom|papa|ammi|lost|dropped|broke|broken|phone died|stolen|beta|daughter|son)\b"
        ):
            keys.add("new_number")
        if has(r"(?:paise|paisay|pese|raqam|رقم|پیسے).{0,24}(?:bhej|transfer kar|send kar|بھیج|منتقل کر)") and not has(
            r"\b(?:mat|نہ|مت)\b"
        ):
            keys.add("local_payment")
    # Suppress the *specific* negated credential expression, never the rest of a message.
    masked = _SAFETY_TIP.sub(" ", flat)
    return (masked if masked != flat else text), keys


def combined_rules(text, data, links, high):
    if not high or not links:
        return set()
    wording_only = re.sub(r"(?:https?://|www\.)\S+", " ", text.lower())
    keys = set()
    prompt = re.search(
        r"\b(verify|sign in|log in|login|update|confirm|pay|billing|restore|unlock|reset|claim|delivery|account|wallet|suspended|blocked|تصدیق|اکاؤنٹ)\b",
        wording_only,
    )
    if re.search(
        r"\b(delivery|package|parcel|shipment)\b.{0,40}\b(cannot|delayed|issue|undelivered|problem|missed|unsuccessful|failed|refused|on hold|held|fee)\b",
        wording_only,
    ):
        keys.add("shipping_lure")
    if prompt:
        if re.search(
            r"\b(urgent|final|expired?|expires|immediately|now|today|within|suspended|blocked|limited|فوری|جلدی|بند)\b",
            wording_only,
        ):
            keys.add("link_pressure")
        hosts = [item.parsed.host for item in links if item.parsed.valid]
        for entry in data.trusted.snapshot():
            if (
                hosts
                and entry.brand
                and re.search(r"\b" + re.escape(entry.brand) + r"\b", wording_only)
                and not any(h == entry.domain or h.endswith("." + entry.domain) for h in hosts)
            ):
                keys.add("brand_mismatch")
                break
    return keys
