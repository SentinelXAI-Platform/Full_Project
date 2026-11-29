"""Optional local-only E2E; never targets an external host."""

from __future__ import annotations

import socket
import threading
import time

import pytest


@pytest.mark.e2e
def test_local_fastapi_protected_route_validation() -> None:
    fastapi = pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    from app.agents.authenticated import validate_session
    from app.contracts.discovery import AuthConfig, AuthenticationType

    app = fastapi.FastAPI()

    @app.get("/protected")
    def protected(authorization: str | None = fastapi.Header(default=None)):
        if authorization == "Bearer local-only-secret":
            return {"ok": True}
        from fastapi.responses import RedirectResponse
        return RedirectResponse("/login", status_code=302)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(30):
        if server.started:
            break
        time.sleep(0.05)
    try:
        config = AuthConfig(target=f"http://127.0.0.1:{port}", auth_type=AuthenticationType.BEARER, protected_endpoint="/protected")
        record = validate_session(scan_id="local-e2e", target=f"http://127.0.0.1:{port}", config=config, headers={"Authorization": "Bearer local-only-secret"})
        assert record.validated
    finally:
        server.should_exit = True
        thread.join(timeout=3)
