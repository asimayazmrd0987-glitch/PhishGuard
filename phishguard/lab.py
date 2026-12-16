"""A small, safe graph projection of actual scored evidence for the DSA lab.

This is a second educational view of the indicators. Unlike the CLI's full
relationship graph, it never includes raw messages, URLs or host names.
"""

from __future__ import annotations

from .ds import Graph, NodeType
from .types import AnalysisResult


def evidence_graph(result: AnalysisResult, limit: int = 9) -> dict:
    """Build a tree using the project's Graph, then run both traversals."""
    graph = Graph()
    nodes = []
    edges = []

    def append(key, name, category, weight=0):
        index = graph.add_node(key, category)
        nodes.append(dict(name=name, weight=weight, kind=category))
        return index

    def connect(source, target, relation):
        graph.add_edge(source, target, relation)
        edges.append([source, target])

    root = append("scan", result.type.value.title() if result.type.value != "URL" else "URL", NodeType.MESSAGE)
    groups = {}
    for indicator in result.indicators[:limit]:
        category = indicator.category.value
        if category not in groups:
            groups[category] = append("group:" + category, "URL" if category == "Url" else category, "GROUP")
            connect(root, groups[category], "includes")
        leaf = append("rule:" + indicator.id, indicator.id, "RULE", indicator.weight)
        connect(groups[category], leaf, "matched")

    def order(visits):
        return [item.node for item in visits]

    return dict(
        nodes=nodes,
        edges=edges,
        bfs=order(graph.bfs(root)),
        dfs=order(graph.dfs(root)),
        omitted=max(0, len(result.indicators) - limit),
    )
