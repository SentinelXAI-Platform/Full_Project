# SentinelX AI Orchestrator & Backend

The central orchestration service (Chief Agent) and API layer for the SentinelX AI Autonomous Cybersecurity Platform.

## Features
- **Chief Agent**: LangGraph-based workflow orchestrator that coordinates assessment pipelines across Discovery, Pentesting, Retest, Patch, and Reporting agents.
- **REST & WebSocket API**: Real-time assessment progress streaming, findings management, and agent orchestration.
- **Frontend Dashboard**: Interactive UI located under `frontend/index.html`.

## Getting Started

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Start the FastAPI server:
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

3. Open the Dashboard:
Open `frontend/index.html` in a web browser or serve it on `http://127.0.0.1:5500`.
