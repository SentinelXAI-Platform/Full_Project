import logging
from typing import Any, Dict, List

from neo4j import GraphDatabase

from app.core.config import settings

logger = logging.getLogger("sentinelx.graph")


class Neo4jKnowledgeGraph:
    def __init__(self, uri=None, user=None, password=None):
        self.uri = uri or settings.NEO4J_URI
        self.user = user or settings.NEO4J_USER
        self.password = password or settings.NEO4J_PASSWORD
        self.driver = None
        self.connect()

    def connect(self):
        try:
            # Handle both bolt:// and neo4j:// URIs
            uri = self.uri
            if uri.startswith("neo4j://"):
                # Convert neo4j:// to bolt:// for the driver
                uri = uri.replace("neo4j://", "bolt://")
            self.driver = GraphDatabase.driver(uri, auth=(self.user, self.password))
            self.driver.verify_connectivity()
            logger.info("Connected to Neo4j at %s", self.uri)
        except Exception as exc:
            self.driver = None
            logger.warning("Failed to connect to Neo4j: %s", exc)

    def close(self):
        if self.driver:
            self.driver.close()

    def seed_initial_knowledge_graph(self, target="127.0.0.1", domain="web_app"):
        """Creates only the real assessment target node — no synthetic company assets."""
        if not self.driver:
            self.connect()
            if not self.driver:
                return False
        cypher = """
        MERGE (dom:Domain {name: $domain})
        MERGE (asset:Asset {hostname: $target})
        ON CREATE SET asset.type = 'Assessment Target', asset.source = 'user_authorized_scan'
        MERGE (dom)-[:CONTAINS_ASSET]->(asset)
        """
        try:
            with self.driver.session() as session:
                session.run(cypher, target=target, domain=domain)
            return True
        except Exception as exc:
            logger.error("Error seeding target node: %s", exc)
            return False

    def write_scan(self, host: str, ip: str, domain: str, services: List[Dict[str, Any]], vulnerabilities: List[Dict[str, Any]]):
        if not self.driver:
            self.connect()
            if not self.driver:
                return False
        cypher = """
        MERGE (dom:Domain {name: $domain})
        MERGE (asset:Asset {hostname: $host})
        SET asset.ip = $ip, asset.type = 'Assessment Target'
        MERGE (dom)-[:CONTAINS_ASSET]->(asset)
        WITH asset
        UNWIND $services AS svc
        MERGE (s:Service {name: svc.name, port: svc.port})
        SET s.version = svc.version
        MERGE (asset)-[:RUNS_SERVICE]->(s)
        WITH asset
        UNWIND $vulnerabilities AS v
        MERGE (vuln:Vulnerability {cve_id: v.cve_id})
        SET vuln.title = v.title, vuln.severity = v.severity
        MERGE (asset)-[:HAS_VULNERABILITY]->(vuln)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    cypher,
                    host=host,
                    ip=ip,
                    domain=domain,
                    services=services or [{"name": "unknown", "port": 0, "version": ""}],
                    vulnerabilities=vulnerabilities or [],
                )
            return True
        except Exception as exc:
            logger.error("Error writing scan graph: %s", exc)
            return False

    def blast_radius(self, hostname: str) -> List[Dict[str, Any]]:
        if not self.driver:
            self.connect()
            if not self.driver:
                return []
        query = """
        MATCH (a:Asset {hostname: $host})
        OPTIONAL MATCH path = (a)-[*1..3]-(n)
        WITH a, collect(DISTINCT labels(n)[0] + ':' + coalesce(n.hostname, n.name, n.cve_id, n.username, '')) AS neighbors
        RETURN a.hostname AS host, a.ip AS ip, neighbors
        """
        try:
            with self.driver.session() as session:
                return [dict(r) for r in session.run(query, host=hostname)]
        except Exception as exc:
            logger.error("Blast radius query failed: %s", exc)
            return []

    def get_topology(self):
        if not self.driver:
            self.connect()
        query = """
        MATCH (n)
        OPTIONAL MATCH (n)-[r]->(m)
        RETURN n, r, m
        """
        nodes_dict = {}
        edges_list = []
        color_map = {
            "Domain": "#06b6d4",
            "Asset": "#3b82f6",
            "Service": "#8b5cf6",
            "Vulnerability": "#ef4444",
            "Agent": "#10b981",
            "User": "#f59e0b",
        }
        if not self.driver:
            return {"nodes": [], "edges": []}
        try:
            with self.driver.session() as session:
                result = session.run(query)
                for record in result:
                    n = record["n"]
                    if n:
                        n_id = str(n.element_id if hasattr(n, "element_id") else n.id)
                        labels = list(n.labels)
                        label_name = labels[0] if labels else "Node"
                        props = dict(n)
                        node_caption = props.get("hostname") or props.get("name") or props.get("cve_id") or props.get("username") or n_id
                        nodes_dict[n_id] = {
                            "id": n_id,
                            "label": f"{label_name}\n({node_caption})",
                            "group": label_name,
                            "color": color_map.get(label_name, "#94a3b8"),
                            "properties": props,
                        }
                    m = record["m"]
                    if m:
                        m_id = str(m.element_id if hasattr(m, "element_id") else m.id)
                        m_labels = list(m.labels)
                        m_label_name = m_labels[0] if m_labels else "Node"
                        m_props = dict(m)
                        m_caption = m_props.get("hostname") or m_props.get("name") or m_props.get("cve_id") or m_props.get("username") or m_id
                        nodes_dict[m_id] = {
                            "id": m_id,
                            "label": f"{m_label_name}\n({m_caption})",
                            "group": m_label_name,
                            "color": color_map.get(m_label_name, "#94a3b8"),
                            "properties": m_props,
                        }
                    r = record["r"]
                    if r and n and m:
                        edges_list.append({
                            "from": str(n.element_id if hasattr(n, "element_id") else n.id),
                            "to": str(m.element_id if hasattr(m, "element_id") else m.id),
                            "label": r.type,
                            "arrows": "to",
                        })
            return {"nodes": list(nodes_dict.values()), "edges": edges_list}
        except Exception as exc:
            logger.error("Error fetching Neo4j topology: %s", exc)
            return {"nodes": [], "edges": []}


neo4j_graph = Neo4jKnowledgeGraph()
