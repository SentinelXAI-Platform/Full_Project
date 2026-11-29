from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.api import assessment, agents, findings, graph, websocket

FRONTEND_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
STATIC_PATH = Path(__file__).resolve().parent.parent / "frontend" / "static"

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    openapi_url=f"{settings.API_V1_STR}/openapi.json"
)

if STATIC_PATH.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_PATH)), name="static")

# CORS Middleware setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(assessment.router, prefix=settings.API_V1_STR)
app.include_router(agents.router, prefix=settings.API_V1_STR)
app.include_router(findings.router, prefix=settings.API_V1_STR)
app.include_router(graph.router, prefix=settings.API_V1_STR)
app.include_router(websocket.router)

@app.get("/")
def root():
    if FRONTEND_PATH.exists():
        return FileResponse(FRONTEND_PATH)
    return {
        "status": "online",
        "system": "SentinelX AI Autonomous Cybersecurity Operating System Platform Layer",
        "version": settings.VERSION,
        "docs": "/docs"
    }

@app.get("/ui")
@app.get("/dashboard")
def serve_dashboard():
    if FRONTEND_PATH.exists():
        return FileResponse(FRONTEND_PATH)
    return {"error": "Frontend index.html not found"}

@app.post("/discovery/auth/test-session")
def forward_test_session(
    target: str = "",
    auth_config_json: str = "{}",
    runtime_headers_json: str = "{}",
):
    from app.api.assessment import test_discovery_auth_session
    return test_discovery_auth_session(target, auth_config_json, runtime_headers_json)

@app.get("/api/health")
def health_check():
    return {"status": "healthy", "service": "SentinelX FastAPI Backend"}
