"""Risk scoring and public scanning facade."""

from __future__ import annotations

from dataclasses import replace
from typing import Optional

from .algorithms import merge_sort
from .analyzers import MessageAnalyzer, UrlAnalysis, UrlAnalyzer
from .detection_data import DetectionData, RiskConfig
from .ds import CustomSet
from .types import AnalysisResult, Indicator, IndicatorCategory, InputType, RiskLevel
from .mail import inspect_email, looks_like_email
from .signals import signal
from .url_parser import looks_like_url


class RiskEngine:
    SAFETY_RECOMMENDATIONS = (
        (
            "phrase_self_harm",
            "This message mentions self-harm or suicide. If you are thinking about harming yourself, "
            "contact local emergency services or a crisis line now and reach out to someone you trust. "
            "If someone else may be in danger, help them reach support. Seek immediate local help for imminent danger.",
        ),
        (
            "phrase_threat",
            "This message contains a direct threat of violence. Do not reply, do not meet the sender, "
            "and do not share your location. Save the message as evidence, block the sender, and contact "
            "local emergency services if you believe the threat is immediate.",
        ),
        (
            "phrase_extortion",
            "This message uses blackmail or extortion pressure. Do not pay, do not send images or "
            "verification codes, and keep the evidence. Save screenshots, block the sender, and report it "
            "to the platform or local authorities.",
        ),
        (
            "phrase_harassment",
            "This message contains abusive or degrading language. Do not engage. Save evidence if you "
            "need it, block and report the sender, and tell someone you trust.",
        ),
    )

    def __init__(self, config: RiskConfig):
        self.config = config

    def evaluate(self, raw: list[Indicator]) -> AnalysisResult:
        """De-duplicate, rank, cap and score a list of indicators.

        Indicator objects supplied by callers are never mutated; applying the
        keyword cap creates a capped copy for the retained result.
        """
        seen = CustomSet[str]()
        unique: list[Indicator] = []
        for indicator in raw:
            if seen.insert(indicator.id):
                unique.append(indicator)
        merge_sort(unique, lambda a, b: a.weight > b.weight)  # stable descending order

        budget = self.config.value("cap.keyword")
        total = 0
        retained: list[Indicator] = []
        for indicator in unique:
            candidate = indicator
            if candidate.category == IndicatorCategory.KEYWORD:
                if budget <= 0:
                    continue
                if candidate.weight > budget:
                    candidate = replace(candidate, weight=budget)
                budget -= candidate.weight
            if candidate.weight <= 0:
                continue
            total += candidate.weight
            retained.append(candidate)

        score = min(100, total)
        level = self.config.level_for(score)
        return AnalysisResult(
            score=score,
            level=level,
            indicators=retained,
            recommendation=self.recommendation_for(level, retained),
        )

    @classmethod
    def recommendation_for(
        cls,
        level: RiskLevel,
        indicators: Optional[list[Indicator]] = None,
    ) -> str:
        present = {indicator.id for indicator in indicators or ()}
        safety_advice = [message for indicator_id, message in cls.SAFETY_RECOMMENDATIONS if indicator_id in present]
        if safety_advice:
            return "\n\n".join(safety_advice)
        if "clipboard_lure" in present:
            return "Close the prompt. Do not paste or run commands. If you already did, contact your IT support team."
        if "remote_access" in present:
            return "Do not grant device access. End unexpected support calls and verify the request with your usual IT contact."
        if present.intersection({"code_request", "indirect_code", "identity_request", "secret_in_url"}):
            return (
                "Keep passwords, codes and ID details private. Contact the organization through a known app or number."
            )
        if present.intersection({"payment_change", "advance_fee", "private_payment", "local_payment"}):
            return "Pause the payment. Confirm the recipient and account details through a separate, trusted channel."
        if "new_number" in present:
            return "Call the person on their previous number before sending money or sharing information."
        if present.intersection({"mail_partial", "link_limit", "malformed_url"}):
            return "Inspection is incomplete. Review the original carefully. Avoid acting on unverified content."
        if level == RiskLevel.LOW:
            return "Few warning signs matched. This does not verify safety. Check unexpected requests in the official app or through a known contact."
        if level == RiskLevel.MEDIUM:
            return "Some suspicious signs were found. Do not enter passwords or payment details until you have checked through the official website or app."
        if level == RiskLevel.HIGH:
            return "Strong warning signs. Avoid links, attachments and payments. Confirm the request through a contact you already trust."
        return "Stop and verify independently. Do not follow instructions, open attachments, send money or disclose a password or code."


class ScanService:
    def __init__(self, data: DetectionData, sensitivity: str = "standard"):
        if sensitivity not in ("standard", "high"):
            raise ValueError("Choose standard or high sensitivity.")
        self.sensitivity = sensitivity
        self.data = data
        self.urls = UrlAnalyzer(data, sensitivity == "high")
        self.messages = MessageAnalyzer(data, sensitivity == "high")
        self.engine = RiskEngine(data.config)

    @staticmethod
    def _collect_findings(url_analysis: UrlAnalysis, result: AnalysisResult) -> None:
        parsed = url_analysis.parsed
        result.findings.urls.append(parsed.original)
        result.findings.domains.append(parsed.host if parsed.valid else "")
        if parsed.valid and parsed.host_is_ip:
            result.findings.ips.append(parsed.host)
        if url_analysis.impersonation and (
            result.findings.impersonation is None
            or url_analysis.impersonation.distance < result.findings.impersonation.distance
        ):
            result.findings.impersonation = url_analysis.impersonation

    def _finish(self, result: AnalysisResult) -> AnalysisResult:
        scored = self.engine.evaluate(result.indicators)
        result.score, result.level = scored.score, scored.level
        result.indicators, result.recommendation = scored.indicators, scored.recommendation
        for indicator in result.indicators:
            if indicator.category == IndicatorCategory.KEYWORD:
                result.findings.keywords.append(indicator.detail)
            if indicator.id == "known_threat":
                result.findings.threat_domains.append(indicator.detail)
        return result

    def scan_url(self, url: str) -> AnalysisResult:
        result = AnalysisResult(type=InputType.URL, input=url)
        analysis = self.urls.analyze(url)
        self._collect_findings(analysis, result)
        result.indicators = analysis.indicators
        return self._finish(result)

    def scan_message(self, text: str, input_type: InputType = InputType.MESSAGE) -> AnalysisResult:
        if input_type == InputType.URL:
            return self.scan_url(text)
        result = AnalysisResult(type=input_type, input=text)
        if not text.strip():
            raise ValueError("Nothing was entered.")
        if input_type == InputType.EMAIL:
            body, links, keys = inspect_email(text, self.data, self.urls.parser)
            analysis = self.messages.analyze(body.strip() or "…", links)
            analysis.indicators.extend(signal(key, self.data) for key in sorted(keys))
        else:
            analysis = self.messages.analyze(text)
        for url in analysis.urls:
            self._collect_findings(url, result)
        result.indicators = analysis.indicators
        return self._finish(result)

    def scan_email(self, text: str) -> AnalysisResult:
        return self.scan_message(text, InputType.EMAIL)

    def scan_auto(self, text: str) -> AnalysisResult:
        """Scan a URL-looking single line as a URL, otherwise as a message."""
        if looks_like_email(text):
            return self.scan_email(text)
        return self.scan_url(text.strip()) if looks_like_url(text.strip()) else self.scan_message(text)


__all__ = ["RiskEngine", "ScanService"]
