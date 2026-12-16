"""Coverage for the shared browser projection and custom heap ordering."""

from pathlib import Path
import json
import unittest

from phishguard import DetectionData, ScanService
from phishguard.batch import scan_lines
from phishguard.scanner_api import analyze, configuration
from phishguard.types import AnalysisResult, Indicator
from phishguard.lab import evidence_graph

ROOT = Path(__file__).resolve().parents[1]


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = DetectionData.load_from_directory(ROOT / "data")

    def test_heap_ties_keep_line_order(self):
        result = scan_lines(
            ScanService(self.data), ["hello", "hello", "please share your otp", "hello", "please share your otp"]
        )
        self.assertEqual([item.line_number for item in result.ranked_items()], [3, 5, 1, 2, 4])
        self.assertEqual(len(result.items), 5)
        self.assertEqual(result.ranked_items(), result.ranked_items())

    def test_connected_traversals(self):
        lab = configuration(self.data)["lab"]["graph"]
        expected = list(range(len(lab["nodes"])))
        self.assertEqual(sorted(lab["dfs"]), expected)
        self.assertEqual(sorted(lab["bfs"]), expected)
        self.assertNotEqual(lab["bfs"], lab["dfs"])
        self.assertEqual(len(lab["edges"]), len(expected) - 1)
        group_ids = [i for i, v in enumerate(lab["nodes"]) if v["kind"] == "GROUP"]
        self.assertEqual(lab["bfs"][1 : 1 + len(group_ids)], group_ids)

    def test_replay_matches_visits(self):
        for sample in configuration(self.data)["samples"]:
            for report in analyze(self.data, dict(text=sample[3], kind=sample[2], sensitivity="high"))["results"]:
                g = report["graph"]
                for walk in ("dfs", "bfs"):
                    frontier = [0]
                    for vertex in g[walk]:
                        self.assertEqual(frontier.pop(0), vertex)
                        children = [b for a, b in g["edges"] if a == vertex]
                        frontier = children + frontier if walk == "dfs" else frontier + children
                    self.assertFalse(frontier)

    def test_omitted_indicators_and_empty_graph(self):
        g = evidence_graph(AnalysisResult())
        self.assertEqual(g["bfs"], [0])
        self.assertEqual(g["dfs"], [0])
        g = evidence_graph(AnalysisResult(indicators=[Indicator(str(idx), "stub", 10) for idx in range(14)]))
        self.assertEqual(g["omitted"], 5)
        self.assertEqual(len(g["nodes"]), 11)

    def test_graph_omits_private_details(self):
        r = analyze(
            self.data, dict(text="Go to https://private.test/page?password=NOTREAL", kind="message", sensitivity="high")
        )
        graph = json.dumps(r["results"][0]["graph"])
        for forbidden in ("NOTREAL", "private.test", "/page", "Go to"):
            self.assertNotIn(forbidden, graph)
