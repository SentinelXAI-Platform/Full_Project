from fastapi import APIRouter
from app.graph.neo4j_client import neo4j_graph

router = APIRouter(prefix="/graph", tags=["Knowledge Graph"])


@router.post("/seed")
def seed_graph(target: str = "https://api.company.com", domain: str = "web_app"):
    """Seeds target assets into Neo4j + In-Memory Knowledge Graph."""
    success = neo4j_graph.seed_initial_knowledge_graph(target, domain)
    topo = neo4j_graph.get_topology()
    if success:
        return {
            "status": "success",
            "backend": topo.get("backend"),
            "neo4j_connected": topo.get("neo4j_connected"),
            "message": f"Knowledge Graph seeded ({topo.get('backend')})",
        }
    return {"status": "fallback", "message": "Knowledge Graph unavailable."}


@router.get("/topology")
def get_graph_topology():
    """Returns nodes, relationships, and stats from the active Knowledge Graph (Neo4j or In-Memory)."""
    return neo4j_graph.get_topology()


@router.get("/blast-radius")
def get_blast_radius(hostname: str):
    """Returns connected neighbors / attack-surface blast radius for a hostname."""
    return {"hostname": hostname, "paths": neo4j_graph.blast_radius(hostname)}
