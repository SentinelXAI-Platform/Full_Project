import shutil
from typing import Any, Dict

from app.core.config import settings


def probe_integrations() -> Dict[str, Any]:
    nmap_bin = shutil.which("nmap")
    yara_ok = False
    yara_error = None
    try:
        import yara  # noqa: F401
        yara_ok = True
    except Exception as exc:
        yara_error = str(exc)

    neo4j_ok = False
    try:
        from app.graph.neo4j_client import neo4j_graph
        if neo4j_graph.driver:
            neo4j_graph.driver.verify_connectivity()
            neo4j_ok = True
    except Exception:
        neo4j_ok = False

    es_ok = False
    try:
        from elasticsearch import Elasticsearch
        es = Elasticsearch(settings.ELASTICSEARCH_URL, request_timeout=2)
        es_ok = bool(es.ping())
    except Exception:
        es_ok = False

    return {
        "nmap_binary": bool(nmap_bin),
        "nmap_path": nmap_bin,
        "socket_fallback_scanner": True,
        "yara": yara_ok,
        "yara_error": yara_error,
        "neo4j": neo4j_ok,
        "elasticsearch": es_ok,
        "openai": bool(settings.OPENAI_API_KEY and not settings.OPENAI_API_KEY.startswith("sk-placeholder")),
        "nvd_api_key_configured": bool(settings.NVD_API_KEY),
        "live_host_mutation": settings.LIVE_HOST_MUTATION,
        "allow_any_target": settings.ALLOW_ANY_TARGET,
        "allowed_targets": settings.allowed_target_list,
        "refused_integrations": [
            "Metasploit exploit execution",
            "Burp Suite active scan / Intruder",
            "iptables/netsh live firewall mutation",
            "OS hardening commands against the host",
        ],
    }
