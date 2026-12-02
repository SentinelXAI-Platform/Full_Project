"""SentinelX Knowledge Graph Engine (Neo4j + Live In-Memory Dual Store).

Automatically writes discovered assets, subdomains, Cloudflare/CDN edges,
non-CDN origin IPs, services, technologies, sitemaps, endpoints, hypotheses,
vulnerabilities/CVEs, patches, and retest verdicts into Neo4j when reachable
AND maintains a synchronized in-memory topology so the UI & Blast Radius queries
always work even when Neo4j (port 7687) is offline.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Dict, List

from neo4j import GraphDatabase

from app.core.config import settings

logger = logging.getLogger("sentinelx.graph")

_COLOR_MAP: Dict[str, str] = {
    "Domain": "#06b6d4",
    "Asset": "#3b82f6",
    "Subdomain": "#38bdf8",
    "OriginIP": "#f97316",
    "CDN": "#64748b",
    "Service": "#8b5cf6",
    "Technology": "#a855f7",
    "Sitemap": "#22c55e",
    "Endpoint": "#10b981",
    "Vulnerability": "#ef4444",
    "Hypothesis": "#f59e0b",
    "Patch": "#14b8a6",
    "Retest": "#84cc16",
    "Agent": "#10b981",
    "User": "#f59e0b",
}


class Neo4jKnowledgeGraph:
    def __init__(self, uri=None, user=None, password=None):
        self.uri = uri or settings.NEO4J_URI
        self.user = user or settings.NEO4J_USER
        self.password = password or settings.NEO4J_PASSWORD
        self.driver = None
        self._lock = threading.Lock()
        self._mem_nodes: Dict[str, Dict[str, Any]] = {}
        self._mem_edges: Dict[tuple[str, str, str], Dict[str, Any]] = {}
        self.connect()

    def connect(self):
        try:
            uri = self.uri
            if uri.startswith("neo4j://"):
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

    def clear(self):
        with self._lock:
            self._mem_nodes.clear()
            self._mem_edges.clear()

    def _upsert_node(self, node_id: str, group: str, caption: str, props: Dict[str, Any] | None = None) -> None:
        clean_id = str(node_id).strip()
        if not clean_id:
            return
        clean_caption = str(caption or clean_id).strip()
        if len(clean_caption) > 48:
            display = clean_caption[:45] + "..."
        else:
            display = clean_caption
        with self._lock:
            existing = self._mem_nodes.get(clean_id, {})
            merged_props = dict(existing.get("properties") or {})
            for k, v in (props or {}).items():
                if v is not None and v != "":
                    merged_props[k] = v
            self._mem_nodes[clean_id] = {
                "id": clean_id,
                "label": f"{group}\n({display})",
                "short_label": display,
                "group": group,
                "color": _COLOR_MAP.get(group, "#94a3b8"),
                "properties": merged_props,
            }

    def _upsert_edge(self, src: str, dst: str, rel_type: str) -> None:
        s = str(src).strip()
        d = str(dst).strip()
        r = str(rel_type).strip()
        if not s or not d or not r:
            return
        with self._lock:
            if s not in self._mem_nodes or d not in self._mem_nodes:
                return
            self._mem_edges[(s, d, r)] = {
                "from": s,
                "to": d,
                "label": r,
                "arrows": "to",
            }

    def seed_initial_knowledge_graph(self, target="127.0.0.1", domain="web_app"):
        """Creates the real assessment target node in memory and Neo4j (if online)."""
        self._upsert_node(f"domain:{domain}", "Domain", str(domain), {"domain": str(domain)})
        self._upsert_node(
            f"asset:{target}",
            "Asset",
            str(target),
            {"hostname": str(target), "type": "Assessment Target", "source": "user_authorized_scan"},
        )
        self._upsert_edge(f"domain:{domain}", f"asset:{target}", "CONTAINS_ASSET")

        if not self.driver:
            return True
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
            return True

    def write_scan(self, host: str, ip: str, domain: str, services: List[Dict[str, Any]], vulnerabilities: List[Dict[str, Any]]):
        self.sync_assessment_graph(
            target=host,
            ip=ip,
            domain=domain,
            services=services,
            findings=vulnerabilities,
        )
        if not self.driver:
            return True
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
        except Exception as exc:
            logger.error("Error writing scan graph to Neo4j: %s", exc)
        return True

    def sync_assessment_graph(
        self,
        *,
        target: str,
        domain: str = "web_app",
        ip: str | None = None,
        services: List[Dict[str, Any]] | None = None,
        subdomains: List[Any] | None = None,
        origin_candidates: List[Dict[str, Any]] | None = None,
        front_end_cdn: List[str] | None = None,
        technologies: List[Any] | None = None,
        sitemap_files: List[Dict[str, Any]] | None = None,
        endpoints: List[Dict[str, Any]] | None = None,
        findings: List[Any] | None = None,
        hypotheses: List[Any] | None = None,
        patch_proposals: Any = None,
        retest_verdict: str | None = None,
    ) -> Dict[str, Any]:
        """Synchronize all assessment artifacts into the Knowledge Graph (live or final)."""
        dom_id = f"domain:{domain}"
        asset_id = f"asset:{target}"
        self._upsert_node(dom_id, "Domain", str(domain), {"domain": str(domain)})
        self._upsert_node(
            asset_id,
            "Asset",
            str(target),
            {"hostname": str(target), "ip": ip or "", "type": "Assessment Target"},
        )
        self._upsert_edge(dom_id, asset_id, "CONTAINS_ASSET")

        for cdn in (front_end_cdn or [])[:10]:
            cdn_s = str(cdn or "").strip()
            if cdn_s:
                cid = f"cdn:{cdn_s}"
                self._upsert_node(cid, "CDN", cdn_s, {"provider": cdn_s})
                self._upsert_edge(asset_id, cid, "FRONTED_BY_CDN")

        for sub in (subdomains or [])[:35]:
            if isinstance(sub, dict):
                host = str(sub.get("hostname") or sub.get("subdomain") or "").strip()
                ips = sub.get("ips") or []
                srcs = sub.get("sources") or []
                is_origin = bool(sub.get("origin_candidate"))
            else:
                host = str(sub or "").strip()
                ips, srcs, is_origin = [], [], False
            if not host or host == target:
                continue
            sid = f"sub:{host}"
            self._upsert_node(sid, "Subdomain", host, {"hostname": host, "ips": ips, "sources": srcs})
            self._upsert_edge(asset_id, sid, "HAS_SUBDOMAIN")
            if is_origin:
                for oip in ips[:3]:
                    oid = f"origin:{oip}"
                    self._upsert_node(oid, "OriginIP", str(oip), {"ip": str(oip), "hostname": host})
                    self._upsert_edge(sid, oid, "POTENTIAL_ORIGIN")

        for cand in (origin_candidates or [])[:15]:
            if not isinstance(cand, dict):
                continue
            cip = str(cand.get("ip") or "").strip()
            chost = str(cand.get("subdomain") or cand.get("hostname") or target).strip()
            if not cip:
                continue
            oid = f"origin:{cip}"
            self._upsert_node(
                oid,
                "OriginIP",
                f"{cip}",
                {
                    "ip": cip,
                    "subdomain": chost,
                    "provider": cand.get("provider") or cand.get("asn") or "",
                    "source": cand.get("source") or "",
                    "verification": cand.get("verification") or "",
                },
            )
            parent = f"sub:{chost}" if f"sub:{chost}" in self._mem_nodes else asset_id
            self._upsert_edge(parent, oid, "POTENTIAL_ORIGIN")

        for svc in (services or [])[:25]:
            if not isinstance(svc, dict):
                continue
            port = svc.get("port") or 0
            name = str(svc.get("name") or svc.get("service") or "service").strip()
            ver = str(svc.get("version") or "").strip()
            svid = f"svc:{target}:{port}/{name}"
            cap = f"{name}:{port}" + (f" ({ver})" if ver else "")
            self._upsert_node(svid, "Service", cap, {"port": port, "name": name, "version": ver})
            self._upsert_edge(asset_id, svid, "RUNS_SERVICE")

        for tech in (technologies or [])[:20]:
            tname = str(tech.get("name") if isinstance(tech, dict) else tech).strip()
            tver = str(tech.get("version") or "") if isinstance(tech, dict) else ""
            if not tname:
                continue
            tid = f"tech:{tname.lower()}"
            self._upsert_node(tid, "Technology", f"{tname}{' ' + tver if tver else ''}", {"name": tname, "version": tver})
            self._upsert_edge(asset_id, tid, "USES_TECH")

        for sm in (sitemap_files or [])[:10]:
            if not isinstance(sm, dict):
                continue
            sm_u = str(sm.get("url") or "").strip()
            if not sm_u:
                continue
            smid = f"sitemap:{sm_u}"
            self._upsert_node(smid, "Sitemap", sm_u, {"url": sm_u, "type": sm.get("type"), "url_count": sm.get("url_count", 0)})
            self._upsert_edge(asset_id, smid, "DECLARES_SITEMAP")

        for ep in (endpoints or [])[:25]:
            if not isinstance(ep, dict):
                continue
            ep_path = str(ep.get("url") or ep.get("path") or "").strip()
            ep_method = str(ep.get("method") or "GET").upper()
            if not ep_path:
                continue
            eid = f"ep:{ep_method}:{ep_path}"
            self._upsert_node(
                eid,
                "Endpoint",
                f"{ep_method} {ep_path}",
                {
                    "method": ep_method,
                    "url": ep_path,
                    "source": ep.get("source") or "",
                    "parameters": ep.get("parameters") or ep.get("params") or [],
                },
            )
            self._upsert_edge(asset_id, eid, "EXPOSES_ENDPOINT")

        vuln_rows_for_neo4j: List[Dict[str, Any]] = []
        for idx, f in enumerate(findings or []):
            if hasattr(f, "model_dump"):
                fd = f.model_dump()
            elif hasattr(f, "dict"):
                fd = f.dict()
            elif isinstance(f, dict):
                fd = f
            else:
                continue
            title = str(fd.get("title") or "Finding").strip()
            sev = str(getattr(fd.get("severity"), "value", fd.get("severity")) or "medium")
            cve = str(fd.get("cve_id") or "")
            fid = f"vuln:{cve or title.lower()[:48]}"
            self._upsert_node(
                fid,
                "Vulnerability",
                f"[{sev.upper()}] {title}",
                {"title": title, "severity": sev, "cve_id": cve, "discovered_by": fd.get("discovered_by") or ""},
            )
            self._upsert_edge(asset_id, fid, "HAS_VULNERABILITY")
            vuln_rows_for_neo4j.append({"cve_id": cve or f"FINDING-{idx + 1}", "title": title, "severity": sev})

        for idx, hyp in enumerate((hypotheses or [])[:12]):
            htitle = str(hyp.get("title") or hyp.get("hypothesis") or f"Hypothesis-{idx + 1}") if isinstance(hyp, dict) else str(hyp)
            hid = f"hyp:{idx + 1}:{htitle[:32]}"
            self._upsert_node(hid, "Hypothesis", htitle, hyp if isinstance(hyp, dict) else {"title": htitle})
            self._upsert_edge(asset_id, hid, "TESTED_HYPOTHESIS")

        if patch_proposals:
            pid = f"patch:{target}"
            summary = patch_proposals.get("summary") if isinstance(patch_proposals, dict) else str(patch_proposals)[:180]
            self._upsert_node(pid, "Patch", "Remediation Plan", {"summary": summary})
            self._upsert_edge(asset_id, pid, "ADDRESSED_BY_PATCH")

        if retest_verdict:
            rid = f"retest:{target}"
            self._upsert_node(rid, "Retest", f"Verdict: {retest_verdict}", {"verdict": retest_verdict})
            self._upsert_edge(asset_id, rid, "VERIFIED_BY_RETEST")

        if self.driver:
            svc_rows = [
                {"name": str(s.get("name") or s.get("service") or "unknown"), "port": int(s.get("port") or 0), "version": str(s.get("version") or "")}
                for s in (services or []) if isinstance(s, dict)
            ]
            try:
                with self.driver.session() as session:
                    session.run(
                        """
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
                        UNWIND $vulns AS v
                        MERGE (vuln:Vulnerability {cve_id: v.cve_id})
                        SET vuln.title = v.title, vuln.severity = v.severity
                        MERGE (asset)-[:HAS_VULNERABILITY]->(vuln)
                        """,
                        domain=str(domain),
                        host=str(target),
                        ip=ip or "",
                        services=svc_rows,
                        vulns=vuln_rows_for_neo4j[:50],
                    )
            except Exception as exc:
                logger.debug("Neo4j live sync skipped: %s", exc)

        return self.get_topology()

    def blast_radius(self, hostname: str) -> List[Dict[str, Any]]:
        if self.driver:
            query = """
            MATCH (a:Asset {hostname: $host})
            OPTIONAL MATCH path = (a)-[*1..3]-(n)
            WITH a, collect(DISTINCT labels(n)[0] + ':' + coalesce(n.hostname, n.name, n.cve_id, n.username, '')) AS neighbors
            RETURN a.hostname AS host, a.ip AS ip, neighbors
            """
            try:
                with self.driver.session() as session:
                    rows = [dict(r) for r in session.run(query, host=hostname)]
                    if rows:
                        return rows
            except Exception as exc:
                logger.error("Blast radius query failed: %s", exc)

        with self._lock:
            aid = f"asset:{hostname}"
            asset = self._mem_nodes.get(aid)
            if not asset:
                return []
            neighbors = [
                f"{self._mem_nodes[e['to']]['group']}:{self._mem_nodes[e['to']].get('short_label', e['to'])}"
                for e in self._mem_edges.values()
                if e["from"] == aid and e["to"] in self._mem_nodes
            ]
            return [{"host": hostname, "ip": asset.get("properties", {}).get("ip", ""), "neighbors": neighbors}]

    def get_topology(self) -> Dict[str, Any]:
        with self._lock:
            mem_nodes = list(self._mem_nodes.values())
            mem_edges = list(self._mem_edges.values())

        if mem_nodes:
            by_group: Dict[str, int] = {}
            for n in mem_nodes:
                g = n.get("group", "Node")
                by_group[g] = by_group.get(g, 0) + 1
            return {
                "backend": "neo4j+memory" if self.driver else "in-memory-fallback",
                "neo4j_connected": bool(self.driver),
                "nodes": mem_nodes,
                "edges": mem_edges,
                "stats": {
                    "node_count": len(mem_nodes),
                    "edge_count": len(mem_edges),
                    "groups": by_group,
                },
            }

        if not self.driver:
            return {
                "backend": "in-memory-fallback",
                "neo4j_connected": False,
                "nodes": [],
                "edges": [],
                "stats": {"node_count": 0, "edge_count": 0, "groups": {}},
            }

        query = """
        MATCH (n)
        OPTIONAL MATCH (n)-[r]->(m)
        RETURN n, r, m
        """
        nodes_dict: Dict[str, Dict[str, Any]] = {}
        edges_list: List[Dict[str, Any]] = []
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
                            "short_label": str(node_caption),
                            "group": label_name,
                            "color": _COLOR_MAP.get(label_name, "#94a3b8"),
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
                            "short_label": str(m_caption),
                            "group": m_label_name,
                            "color": _COLOR_MAP.get(m_label_name, "#94a3b8"),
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
            return {
                "backend": "neo4j",
                "neo4j_connected": True,
                "nodes": list(nodes_dict.values()),
                "edges": edges_list,
                "stats": {"node_count": len(nodes_dict), "edge_count": len(edges_list), "groups": {}},
            }
        except Exception as exc:
            logger.error("Error fetching Neo4j topology: %s", exc)
            return {
                "backend": "in-memory-fallback",
                "neo4j_connected": False,
                "nodes": [],
                "edges": [],
                "stats": {"node_count": 0, "edge_count": 0, "groups": {}},
            }


neo4j_graph = Neo4jKnowledgeGraph()
