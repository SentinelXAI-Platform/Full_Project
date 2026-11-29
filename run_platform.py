"""
SentinelX AI Platform - Unified Autonomous Operating System Launcher
Single command to launch the entire platform, backend, and dashboard.
"""
import sys
import os
import time
import subprocess
import webbrowser
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
ORCHESTRATOR_DIR = ROOT_DIR / "01_Orchestrator_Eslam_Ahmed"

def check_local_model():
    """Checks if LM Studio or local OpenAI-compatible endpoint is running."""
    import urllib.request
    import json
    
    ports = [1235, 1234]
    for port in ports:
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/models", headers={"User-Agent": "SentinelX"})
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode())
                    models = [m.get("id") for m in data.get("data", [])]
                    print(f"  [+] Local AI Engine detected on port {port}: {models[:2]}")
                    return f"http://127.0.0.1:{port}/v1"
        except Exception:
            continue
    print("  [i] Note: Local LM Studio server not detected. Platform will use cloud/fallback models.")
    return None

def main():
    print("=" * 65)
    print("    🛡️  SENTINELX AI - AUTONOMOUS CYBERSECURITY OPERATING SYSTEM  🛡️")
    print("=" * 65)
    print("  • Working Directory:", ROOT_DIR)
    
    local_api = check_local_model()
    if local_api:
        os.environ["OPENAI_API_BASE"] = local_api
        os.environ["OPENAI_API_KEY"] = "lm-studio"

    server_host = "127.0.0.1"
    server_port = 8000
    server_url = f"http://{server_host}:{server_port}/"

    print(f"\n  [+] Starting SentinelX Enterprise Orchestrator on {server_url} ...")
    print("  [+] Dashboard UI: Accessible at http://127.0.0.1:8000/")
    print("  [+] API Docs: Accessible at http://127.0.0.1:8000/docs")
    print("  [!] Press Ctrl+C in this terminal to safely stop the platform.\n")

    # Launch browser after a brief delay
    def open_browser():
        time.sleep(2)
        try:
            webbrowser.open(server_url)
        except Exception:
            pass

    import threading
    threading.Thread(target=open_browser, daemon=True).start()

    # Launch Uvicorn server in foreground
    os.chdir(ORCHESTRATOR_DIR)
    sys.path.insert(0, str(ORCHESTRATOR_DIR))

    import uvicorn
    uvicorn.run("app.main:app", host=server_host, port=server_port, log_level="info")

if __name__ == "__main__":
    main()
