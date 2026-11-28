"""
Full-Fidelity Black-Box Behavioral Web Digital Twin Emulator (`web_twin_emulator.py`)
Replays captured HTML pages, CSS stylesheets, JS scripts, images, headers, and interactive
form submissions from `web_snapshot.json` inside an isolated Docker container (`10.250.1.20:8080`).
"""

import base64
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SNAPSHOT_PATH = os.environ.get("WEB_SNAPSHOT_PATH", "/app/web_snapshot.json")


def load_snapshot() -> dict:
    if os.path.exists(SNAPSHOT_PATH):
        with open(SNAPSHOT_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"base_url": "http://localhost", "routes": {}, "assets": {}}


class BehavioralWebTwinHandler(BaseHTTPRequestHandler):
    def _serve_emulated(self, method: str, post_payload: str = ""):
        snap = load_snapshot()
        routes = snap.get("routes", {})
        assets = snap.get("assets", {})
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"

        if path == "/__twin_manifest__":
            payload = json.dumps({
                "twin_mode": "blackbox_url",
                "original_target": snap.get("base_url"),
                "captured_at": snap.get("captured_at"),
                "excluded_keywords": snap.get("excluded_keywords", []),
                "discovered_paths": list(routes.keys()),
                "captured_assets_count": len(assets),
                "discovered_forms": snap.get("forms", []),
            }, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        # Serve static assets (CSS, JS, Images, Fonts)
        asset_data = assets.get(path)
        if asset_data:
            raw_bytes = base64.b64decode(asset_data.get("b64", ""))
            ctype = asset_data.get("content_type", "application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Digital-Twin", "BlackBox-Web-Asset")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        # Serve HTML routes
        route_data = routes.get(path) or routes.get(path.rstrip("/")) or routes.get(path + "/")
        if not route_data:
            msg = (
                f"<html><body style='font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:2rem;'>"
                f"<h2>[Digital Twin] Route Not In Snapshot: {path}</h2>"
                f"<p>Available captured routes: {', '.join(routes.keys())}</p>"
                f"<a href='/' style='color:#38bdf8;'>Return to Home (/)</a>"
                f"</body></html>"
            ).encode("utf-8")
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Digital-Twin", "BlackBox-Web-Emulator")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return

        status = int(route_data.get("status_code", 200))
        headers = route_data.get("headers", {})
        body_text = route_data.get("body", "")

        ctype = headers.get("Content-Type", "text/html; charset=utf-8")
        if "text/html" in ctype.lower():
            twin_banner = f"""
            <div id="__dt_banner__" style="position:fixed;bottom:12px;right:12px;z-index:999999;background:rgba(15,23,42,0.94);color:#2dd4bf;border:1px solid #14b8a6;padding:8px 14px;border-radius:8px;font-family:monospace;font-size:12px;box-shadow:0 4px 20px rgba(0,0,0,0.5);">
              ● DIGITAL TWIN ISOLATED REPLICA ({snap.get('base_url')}{path})
              {f' | Last Form Input: {post_payload}' if post_payload else ''}
            </div>
            <script>
              document.addEventListener('submit', function(e) {{
                e.preventDefault();
                const fd = new FormData(e.target);
                const entries = Array.from(fd.entries()).map(([k,v]) => k + '=' + v).join('&');
                alert('[Digital Twin Sandbox] Intercepted Form Submission safely inside Twin:\n' + (entries || '(submitted)'));
              }});
            </script>
            """
            if "</body>" in body_text:
                body_text = body_text.replace("</body>", twin_banner + "</body>")
            else:
                body_text += twin_banner

        body_bytes = body_text.encode("utf-8", errors="replace")

        self.send_response(status)
        for k, v in headers.items():
            kl = k.lower()
            if kl not in (
                "transfer-encoding",
                "content-encoding",
                "content-length",
                "connection",
                "content-security-policy",
                "x-frame-options",
            ):
                self.send_header(k, v)
        self.send_header("X-Digital-Twin", "BlackBox-Web-Emulator")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        self._serve_emulated("GET", post_payload=parsed.query)

    def do_POST(self):
        content_len = int(self.headers.get("Content-Length", 0))
        payload = ""
        if content_len > 0:
            payload = self.rfile.read(content_len).decode("utf-8", errors="replace")
        self._serve_emulated("POST", post_payload=payload)

    def do_HEAD(self):
        self._serve_emulated("HEAD")


def main():
    port = int(os.environ.get("WEB_TWIN_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), BehavioralWebTwinHandler)
    print(f"[*] Full-Fidelity Black-Box Web Digital Twin listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
