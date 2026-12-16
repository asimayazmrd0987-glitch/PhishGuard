"""Transport-independent contracts used by the browser and desktop interfaces."""

from __future__ import annotations

import json
from pathlib import Path

from .batch import scan_lines
from .engine import ScanService
from .lab import evidence_graph
from .mail import MAX_MAIL
from .signals import RULES
from .version import __version__

WEB = Path(__file__).with_name("web")
KINDS = ("auto", "message", "url", "email", "batch")
MAX_BATCH = 100
# This mapping is also the catalogue in the UI. Scan-specific details stay out
# of reports and the session history. Only local rule text is included.
BASE = {
    "known_threat": (
        "Local list match",
        "A domain matches an entry in the local watchlist. The bundled list contains synthetic examples.",
    ),
    "ip_host": ("Numeric destination", "An IP address obscures the site name. This also occurs on internal networks."),
    "suspicious_tld": ("Unusual domain ending", "The suffix is on the local review list. This alone is weak evidence."),
    "url_shortener": ("Shortened URL", "The final destination is hidden. PhishGuard does not expand links online."),
    "many_subdomains": ("Deep subdomain chain", "Multiple subdomains may obscure the registered name."),
    "many_hyphens": ("Repeated hyphens", "Numerous hyphens can make the true domain harder to see."),
    "long_host": ("Long host name", "A long host name may obscure the registered domain."),
    "digits_in_domain": ("Digits mixed with letters", "Numbers inside a domain can resemble familiar letters."),
    "punycode": (
        "Internationalized domain",
        "Check visually similar letters in the name. Many such addresses are legitimate.",
    ),
    "brand_embedded": ("Brand in a different domain", "A trusted name appears inside an unrelated domain."),
    "lookalike_domain": (
        "Look-alike domain",
        "The spelling is close to a configured brand. Check the address independently.",
    ),
    "malformed_url": ("Malformed address", "The URL parser could not read the full address."),
    "unusual_scheme": ("Unusual protocol", "This protocol is outside the standard web protocols checked here."),
    "userinfo_trick": ("Hidden host after @", "The address includes user information before its actual host."),
    "long_url": ("Long link", "A long address can obscure a destination."),
    "encoded_chars": ("Encoded characters", "Several encoded characters make this link harder to read."),
    "redirect_param": ("Embedded URL", "A parameter contains a second address. This may redirect visitors."),
    "phrase_urgency": ("Time pressure", "The sender tries to rush a decision."),
    "phrase_credential": (
        "Account or identity prompt",
        "The wording resembles a request to verify or update an account.",
    ),
    "phrase_financial": ("Payment language", "A phrase mentions a payment, fee or financial information."),
    "phrase_delivery": ("Delivery problem", "The wording suggests a package or delivery issue."),
    "phrase_prize": ("Prize or reward", "The wording mentions a prize, giveaway or unsolicited reward."),
    "phrase_self_harm": (
        "Personal safety",
        "Possible self-harm language. Take this seriously and seek appropriate help.",
    ),
    "phrase_threat": ("Direct threat", "The text includes language associated with a direct threat of harm."),
    "phrase_extortion": ("Possible blackmail", "The text appears to use threats to demand money or information."),
    "phrase_harassment": ("Possible harassment", "The text includes degrading language directed at someone."),
    "excessive_punct": ("Repeated punctuation", "Heavy punctuation can exaggerate urgency."),
    "all_caps": ("Capital letters", "Much of the text is written in capitals."),
    "repeated_chars": ("Stretched words", "A long run of repeated letters can occur in spam."),
    "encoded_text": ("Opaque text", "A long code-like string may conceal content."),
}
ALIASES = {
    "lookalike_domain": "lookalike",
    "malformed_url": "malformed",
    "phrase_credential": "credential_request",
    "phrase_financial": "financial_request",
}


def catalogue(data):
    rules = {}
    for key, (title, description) in BASE.items():
        name = ALIASES.get(key, key.removeprefix("phrase_"))
        group = (
            "Messages"
            if key.startswith("phrase_") or key in {"all_caps", "excessive_punct", "repeated_chars", "encoded_text"}
            else "Links"
        )
        if name in ("threat", "extortion", "self_harm", "harassment"):
            group = "Safety"
        rules[key] = dict(
            title=title, description=description, weight=data.config.weight("weight." + name), group=group, extra=False
        )
    for key, rule in RULES.items():
        group = {"Email": "Email", "Message": "Messages"}.get(rule.group.value, "Links")
        rules[key] = dict(
            title=rule.title,
            description=rule.explanation,
            weight=data.config.weight("weight." + key),
            group=group,
            extra=rule.high_only,
        )
    for word in data.keywords.words_with_prefix("", limit=data.keywords.size):
        rules["keyword:" + word] = dict(
            title="Keyword · " + word,
            description="A word on the local list. Context matters. Keyword points are capped.",
            weight=data.keywords.find(word).weight or data.config.weight("weight.keyword"),
            group="Keywords",
            extra=False,
        )
    return rules


def configuration(data, sensitivity="high"):
    samples = json.loads((WEB / "samples.json").read_text(encoding="utf-8"))
    demo = ScanService(data, "high").scan_message(samples[0][3])
    return dict(
        version=__version__,
        lab=report(demo),
        trieNodes=data.keywords.node_count,
        sensitivity=sensitivity,
        rules=catalogue(data),
        samples=samples,
        thresholds=[data.config.value("threshold." + x + "_max") for x in ("low", "medium", "high")],
        cap=data.config.value("cap.keyword"),
        maxUrls=data.config.value("limit.max_urls"),
        maxMessage=data.config.value("limit.max_message"),
        maxMail=MAX_MAIL,
        maxBatch=MAX_BATCH,
        phrases=len(data.phrases),
        trusted=data.trusted.size,
        watchlist=data.threats.size,
    )


def report(result, line=None):
    # No message text, parameter values, URL paths, sender addresses or filenames.
    match = result.findings.impersonation
    return dict(
        graph=evidence_graph(result),
        type=result.type.value,
        score=result.score,
        level=result.level.name,
        line=line,
        recommendation=result.recommendation,
        indicators=[dict(id=i.id, weight=i.weight, group=i.category.value) for i in result.indicators],
        domains=list(dict.fromkeys(d for d in result.findings.domains if d)),
        links=len(result.findings.urls),
        brand=match.trusted_domain if match else None,
        distance=match.distance if match and not match.embedded else None,
    )


def analyze(data, payload):
    if not isinstance(payload, dict):
        raise ValueError("Expected a scan request.")
    text, kind, sensitivity = (payload.get(k) for k in ("text", "kind", "sensitivity"))
    if kind not in KINDS or sensitivity not in ("standard", "high"):
        raise ValueError("Choose a scan type and sensitivity.")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Paste something to analyze first.")
    if len(text) > MAX_MAIL or any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        raise ValueError("Input is too long or incorrectly encoded. Use plain UTF-8 text.")
    if "\x00" in text:
        raise ValueError("This looks like binary data. Use a text file or a text email.")
    service = ScanService(data, sensitivity)
    if kind == "batch":
        lines = text.splitlines()
        if sum(bool(s.strip()) and not s.lstrip().startswith("#") for s in lines) > MAX_BATCH:
            raise ValueError("Limit the batch to 100 entries. No partial batch was scanned.")
        batch = scan_lines(service, lines)
        if not batch.items:
            raise ValueError(
                "No usable entries. Paste one short message or URL per line. Lines starting with # are skipped."
            )
        return dict(
            results=[report(x.result, x.line_number) for x in batch.ranked_items()],
            errors=[n for n, _ in batch.errors],
            skipped=batch.skipped,
        )
    if kind == "url" and any(c.isspace() for c in text.strip()):
        raise ValueError("Use one link without spaces or switch to Auto-detect.")
    fn = {
        "url": service.scan_url,
        "message": service.scan_message,
        "email": service.scan_email,
        "auto": service.scan_auto,
    }[kind]
    return dict(results=[report(fn(text.strip()))], errors=[], skipped=0)
