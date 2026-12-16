"""Compare two policies on the small teaching set. No network or history."""

from __future__ import annotations
import json
from pathlib import Path
from phishguard import DetectionData, ScanService, RiskLevel

ROOT = Path(__file__).resolve().parent


def evaluate(policy, examples, data):
    scanner = ScanService(data, policy)
    matrix = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    mistakes = []
    for group, items in examples.items():
        for idx, item in enumerate(items, 1):
            result = scanner.scan_auto(item)
            raised = result.level >= RiskLevel.MEDIUM
            correct = raised == (group == "review")
            key = ("T" if correct else "F") + ("P" if raised else "N")
            matrix[key] += 1
            if not correct:
                mistakes.append(f"{key} {group} #{idx} ({result.score})")
    return matrix, mistakes


if __name__ == "__main__":
    examples = json.loads((ROOT / "examples/evaluation.json").read_text(encoding="utf-8"))
    data = DetectionData.load_from_directory(ROOT / "data")
    print("Synthetic teaching examples only. Positive = MEDIUM or higher.")
    for profile in ("standard", "high"):
        matrix, mistakes = evaluate(profile, examples, data)
        print(profile, matrix)
        for line in mistakes:
            print(" ", line)
