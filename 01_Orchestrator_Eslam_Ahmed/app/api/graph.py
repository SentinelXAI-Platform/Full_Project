from fastapi import APIRouter
from app.graph.neo4j_client import neo4j_graph

router = APIRouter(prefix="/graph", tags=["Knowledge Graph"])

@router.post("/seed")
def seed_graph(target: str = "https://api.company.com", domain: str = "web_app"):
    """Seeds target assets, services, vulnerabilities, and agent relations into Neo4j Knowledge Graph."""
    success = neo4j_graph.seed_initial_knowledge_graph(target, domain)
    if success:
        return {"status": "success", "message": "Knowledge Graph seeded successfully in Neo4j!"}
    return {"status": "fallback", "message": "Neo4j database not reachable or starting up."}

@router.get("/topology")
def get_graph_topology():
    """Returns nodes & relationships from Neo4j Knowledge Graph for UI visualization."""
    return neo4j_graph.get_topology()
