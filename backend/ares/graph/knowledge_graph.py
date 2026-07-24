from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ares.models import ThreatEvent


@dataclass(slots=True)
class GraphNode:
    node_type: str
    node_id: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class GraphEdge:
    source: str
    target: str
    relation: str
    weight: float = 1.0
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class KnowledgeGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self.adjacency: dict[str, set[str]] = defaultdict(set)

    def _key(self, node_type: str, node_id: str) -> str:
        return f"{node_type}:{node_id}"

    def upsert_node(self, node_type: str, node_id: str, **attributes: Any) -> GraphNode:
        key = self._key(node_type, node_id)
        node = self.nodes.get(key)
        if node is None:
            node = GraphNode(node_type=node_type, node_id=node_id, attributes=dict(attributes))
            self.nodes[key] = node
        else:
            node.attributes.update(attributes)
        return node

    def add_edge(self, source_type: str, source_id: str, target_type: str, target_id: str, relation: str, weight: float = 1.0) -> None:
        source_key = self._key(source_type, source_id)
        target_key = self._key(target_type, target_id)
        self.upsert_node(source_type, source_id)
        self.upsert_node(target_type, target_id)
        self.edges.append(GraphEdge(source=source_key, target=target_key, relation=relation, weight=weight))
        self.adjacency[source_key].add(target_key)

    def ingest_event(self, event: ThreatEvent, campaign_id: str | None = None) -> None:
        self.upsert_node("ip", event.client_ip, country=event.country, asn=event.autonomous_system)
        self.upsert_node("ja4", event.ja4)
        self.upsert_node("payload", event.payload_hash)
        self.upsert_node("behavior", event.behavior_signature, attack_type=event.attack_type)
        self.upsert_node("endpoint", event.endpoint, method=event.method)
        self.add_edge("ip", event.client_ip, "ja4", event.ja4, "observed_with")
        self.add_edge("ip", event.client_ip, "payload", event.payload_hash, "sent")
        self.add_edge("ja4", event.ja4, "behavior", event.behavior_signature, "correlates_to")
        self.add_edge("behavior", event.behavior_signature, "endpoint", event.endpoint, "targets")
        if campaign_id:
            self.upsert_node("campaign", campaign_id, attack_type=event.attack_type)
            self.add_edge("campaign", campaign_id, "ip", event.client_ip, "includes")
            self.add_edge("campaign", campaign_id, "ja4", event.ja4, "includes")

    def entity_context(self, node_type: str, node_id: str) -> dict[str, Any]:
        key = self._key(node_type, node_id)
        neighbors = sorted(self.adjacency.get(key, set()))
        return {
            "node": self.nodes.get(key).attributes if key in self.nodes else {},
            "neighbors": neighbors,
            "degree": len(neighbors),
        }

    def export_cypher(self, limit: int = 200) -> list[str]:
        statements: list[str] = []
        for node in list(self.nodes.values())[:limit]:
            statements.append(
                f"MERGE (n:{node.node_type.title().replace('-', '')} {{id: '{node.node_id}'}}) SET n += {node.attributes!r}"
            )
        for edge in self.edges[:limit]:
            source_type, source_id = edge.source.split(":", 1)
            target_type, target_id = edge.target.split(":", 1)
            statements.append(
                f"MATCH (a:{source_type.title().replace('-', '')} {{id: '{source_id}'}}), (b:{target_type.title().replace('-', '')} {{id: '{target_id}'}}) MERGE (a)-[:{edge.relation.upper()} {{weight: {edge.weight}}}]->(b)"
            )
        return statements

    def summary(self) -> dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "topology": {key: len(value) for key, value in sorted(self.adjacency.items(), key=lambda item: len(item[1]), reverse=True)[:25]},
        }
