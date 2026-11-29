"""
Choice 1: Windows / Cross-Platform Docker & Interactive Web Digital Twin
(`windows_docker_twin.py`)

Features:
1. Target-First Blank Canvas: Starts empty until Network OR Web URL is selected.
2. Full-Fidelity Web Digital Twin Capture: Crawls HTML routes, stylesheets (CSS),
   scripts, and images from the target website (excluding sensitive routes) and
   emulates the complete interactive website inside an isolated Docker container
   (`10.250.1.20:8080`, also exposed locally at `http://127.0.0.1:8090/twin/preview/`).
3. Interactive Live Preview + Topology Canvas: Lets you switch between the animated
   packet topology view AND an interactive live browser preview of the cloned website
   so you can browse, click links, and submit forms on the Digital Twin directly.
4. Auto-Cleanup of stale Docker containers & networks before deployment to prevent
   name or subnet pool conflicts across project directories.
"""

import argparse
import base64
import glob
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
import uuid
import webbrowser
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import HTTPServer, SimpleHTTPRequestHandler
from typing import Any, Dict, List, Optional, Tuple

import network_discovery


EXCLUDED_PATH_KEYWORDS = (
    "/logout",
    "/login",
    "/signin",
    "/signup",
    "/register",
    "/admin",
    "/dashboard",
    "/wp-admin",
    "/wp-login",
    "/delete",
    "/remove",
    "/reset",
    "/auth",
    "/callback",
)


def is_safe_in_scope_path(path: str) -> bool:
    lower_path = path.lower()
    return not any(bad in lower_path for bad in EXCLUDED_PATH_KEYWORDS)


TWIN_EMULATOR_SCRIPT = '''"""
Universal Multi-Port Service Banner Emulator (`twin_service_emulator.py`)
"""

import json
import os
import socket
import sys
import threading
import time


def handle_client(conn: socket.socket, addr, port: int, service: str, banner: str, hostname: str, ip: str):
    try:
        conn.settimeout(5.0)
        if port in (80, 443, 8000, 8080, 8443):
            try:
                _ = conn.recv(1024)
            except Exception:
                pass
            body = (
                f"<html><head><title>Digital Twin Node - {hostname} ({ip})</title></head>"
                f"<body style='font-family:monospace;background:#0f172a;color:#38bdf8;padding:2rem;'>"
                f"<h2>[Digital Twin Emulated HTTP Service]</h2>"
                f"<p><b>Host:</b> {hostname} ({ip}:{port})</p>"
                f"<p><b>Emulated Banner:</b> {banner}</p>"
                f"</body></html>"
            )
            resp = (
                f"HTTP/1.1 200 OK\\r\\n"
                f"Server: {banner}\\r\\n"
                f"Content-Type: text/html; charset=utf-8\\r\\n"
                f"Content-Length: {len(body)}\\r\\n"
                f"Connection: close\\r\\n\\r\\n"
                f"{body}"
            )
            conn.sendall(resp.encode("utf-8", errors="ignore"))
        else:
            greeting = f"{banner}\\r\\n"
            conn.sendall(greeting.encode("utf-8", errors="ignore"))
            try:
                data = conn.recv(512)
                if data:
                    conn.sendall(f"ACK from {hostname} ({service} on port {port})\\r\\n".encode("utf-8"))
            except Exception:
                pass
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def start_listener(bind_ip: str, port: int, service: str, banner: str, hostname: str):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((bind_ip, port))
        srv.listen(32)
        print(f"[+] Twin node {hostname} listening on {bind_ip}:{port} ({service}) -> {banner}", flush=True)
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=handle_client,
                args=(conn, addr, port, service, banner, hostname, bind_ip),
                daemon=True,
            )
            t.start()
    except Exception as exc:
        print(f"[!] Could not bind port {port} ({service}): {exc}", flush=True)


def load_ports_for_node() -> list:
    if len(sys.argv) > 1:
        try:
            return json.loads(sys.argv[1])
        except Exception:
            pass

    node_id = os.environ.get("TWIN_NODE_ID")
    bp_path = os.environ.get("TWIN_BLUEPRINT_PATH", "/app/network_blueprint.json")
    if node_id and os.path.exists(bp_path):
        try:
            with open(bp_path, "r", encoding="utf-8") as f:
                bp = json.load(f)
            for node in bp.get("nodes", []):
                if node.get("id") == node_id:
                    return node.get("open_ports", [])
        except Exception as exc:
            print(f"[!] Failed reading blueprint {bp_path}: {exc}", flush=True)

    ports_json = os.environ.get("TWIN_PORTS_JSON", "[]")
    try:
        return json.loads(ports_json)
    except Exception:
        return []


def main():
    hostname = os.environ.get("TWIN_HOSTNAME", socket.gethostname())
    bind_ip = os.environ.get("TWIN_BIND_IP", "0.0.0.0")
    ports = load_ports_for_node()

    threads = []
    for p in ports:
        port_num = int(p.get("port", 80))
        service = str(p.get("service", "tcp"))
        banner = str(p.get("banner", "Service Ready"))
        t = threading.Thread(
            target=start_listener,
            args=(bind_ip, port_num, service, banner, hostname),
            daemon=True,
        )
        t.start()
        threads.append(t)

    print(f"[*] Digital Twin Emulator active for {hostname} with {len(threads)} open service(s).", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
'''


WEB_TWIN_EMULATOR_SCRIPT = '''"""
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
                alert('[Digital Twin Sandbox] Intercepted Form Submission safely inside Twin:\\n' + (entries || '(submitted)'));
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
'''


class FullWebAssetAndLinkExtractor(HTMLParser):
    """Extracts internal page links, HTML forms, CSS stylesheets, scripts, and images."""

    def __init__(self):
        super().__init__()
        self.links: List[str] = []
        self.asset_urls: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attr_dict = dict(attrs)
        if tag == "a" and attr_dict.get("href"):
            self.links.append(attr_dict["href"])
        elif tag == "link" and attr_dict.get("href"):
            self.asset_urls.append(attr_dict["href"])
        elif tag in ("script", "img", "source") and attr_dict.get("src"):
            self.asset_urls.append(attr_dict["src"])
        elif tag == "form":
            self._current_form = {
                "action": attr_dict.get("action", ""),
                "method": (attr_dict.get("method") or "GET").upper(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            self._current_form["inputs"].append({
                "name": attr_dict.get("name", ""),
                "type": attr_dict.get("type", "text"),
            })

    def handle_endtag(self, tag: str):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def capture_blackbox_web_snapshot(
    target_url: str,
    max_pages: int = 15,
    max_assets: int = 45,
    output_dir: str = "web_twin_target",
    delay_sec: float = 0.15,
) -> Dict[str, Any]:
    os.makedirs(output_dir, exist_ok=True)
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed_base = urllib.parse.urlparse(target_url)
    base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    queue = [parsed_base.path or "/"]
    visited = set()
    routes: Dict[str, Any] = {}
    assets: Dict[str, Any] = {}
    asset_queue: List[str] = []
    all_forms: List[Dict[str, Any]] = []

    print(f"[*] Crawling target website (Full-Fidelity Black-Box Mode): {base_origin}...")

    while queue and len(visited) < max_pages:
        rel_path = queue.pop(0)
        if not rel_path.startswith("/"):
            rel_path = "/" + rel_path
        if rel_path in visited:
            continue
        visited.add(rel_path)

        if not is_safe_in_scope_path(rel_path):
            print(f"    [-] Excluded sensitive path: {rel_path}")
            continue

        full_url = urllib.parse.urljoin(base_origin, rel_path)
        try:
            req = urllib.request.Request(
                full_url,
                headers={"User-Agent": "SentinelX-WebTwin-Recorder/2.0"},
            )
            with urllib.request.urlopen(req, timeout=12.0) as resp:
                status_code = resp.getcode()
                resp_headers = dict(resp.headers.items())
                raw_bytes = resp.read(500_000)
                body_text = raw_bytes.decode("utf-8", errors="replace")

                body_text = body_text.replace(base_origin + "/", "/").replace(base_origin, "/")

                routes[rel_path] = {
                    "status_code": status_code,
                    "headers": resp_headers,
                    "body": body_text,
                }
                print(f"    [+] Captured Route [{status_code}] {rel_path} ({len(body_text)} bytes)")

                content_type = resp_headers.get("Content-Type", "")
                if "text/html" in content_type.lower():
                    parser = FullWebAssetAndLinkExtractor()
                    parser.feed(body_text)
                    for form in parser.forms:
                        form["found_on"] = rel_path
                        all_forms.append(form)
                    for href in parser.links:
                        if href.startswith(("#", "mailto:", "tel:", "javascript:")):
                            continue
                        joined = urllib.parse.urljoin(full_url, href)
                        p_link = urllib.parse.urlparse(joined)
                        if p_link.netloc == parsed_base.netloc:
                            next_path = p_link.path or "/"
                            if (
                                next_path not in visited
                                and next_path not in queue
                                and is_safe_in_scope_path(next_path)
                            ):
                                queue.append(next_path)
                    for a_url in parser.asset_urls:
                        joined_a = urllib.parse.urljoin(full_url, a_url)
                        p_a = urllib.parse.urlparse(joined_a)
                        if p_a.netloc == parsed_base.netloc and p_a.path:
                            if p_a.path not in asset_queue:
                                asset_queue.append(p_a.path)
            time.sleep(delay_sec)
        except Exception as exc:
            print(f"    [!] Skipped route {rel_path}: {exc}")

    for asset_path in asset_queue[:max_assets]:
        if asset_path in assets:
            continue
        full_asset_url = urllib.parse.urljoin(base_origin, asset_path)
        try:
            req = urllib.request.Request(
                full_asset_url,
                headers={"User-Agent": "SentinelX-WebTwin-Recorder/2.0"},
            )
            with urllib.request.urlopen(req, timeout=8.0) as a_resp:
                ctype = a_resp.headers.get("Content-Type", "application/octet-stream")
                a_bytes = a_resp.read(1_000_000)
                assets[asset_path] = {
                    "content_type": ctype,
                    "b64": base64.b64encode(a_bytes).decode("ascii"),
                }
        except Exception:
            pass

    print(f"    [+] Captured {len(assets)} static asset(s) (CSS/JS/Images) for full visual fidelity.")

    snapshot = {
        "twin_mode": "blackbox_url",
        "base_url": base_origin,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "excluded_keywords": list(EXCLUDED_PATH_KEYWORDS),
        "total_routes": len(routes),
        "total_assets": len(assets),
        "forms": all_forms,
        "routes": routes,
        "assets": assets,
    }

    snap_path = os.path.join(output_dir, "web_snapshot.json")
    with open(snap_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, ensure_ascii=False)

    emulator_path = os.path.join(output_dir, "web_twin_emulator.py")
    with open(emulator_path, "w", encoding="utf-8") as f:
        f.write(WEB_TWIN_EMULATOR_SCRIPT)

    print(f"[+] Saved Full-Fidelity Web Twin snapshot: {snap_path}")
    return snapshot


def get_docker_compose_cmd() -> List[str]:
    try:
        res = subprocess.run(
            ["docker", "compose", "version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
        )
        if res.returncode == 0:
            return ["docker", "compose"]
    except Exception:
        pass

    if shutil.which("docker-compose"):
        return ["docker-compose"]

    return ["docker-compose"]


def compute_safe_docker_subnet(blueprint: Dict[str, Any]) -> Tuple[str, str]:
    env = blueprint.get("environment", {})
    live_cidr = env.get("subnet_cidr", "192.168.50.0/24")
    mode = blueprint.get("discovery_mode", "live_network_scan")

    base_ip = live_cidr.split("/")[0]
    octets = base_ip.split(".")
    third_octet = octets[2] if len(octets) == 4 else "1"

    if mode == "live_network_scan" or live_cidr.startswith("192.168.1."):
        twin_prefix = f"10.250.{third_octet}"
        twin_cidr = f"{twin_prefix}.0/24"
    else:
        twin_prefix = f"{octets[0]}.{octets[1]}.{third_octet}"
        twin_cidr = live_cidr

    return twin_cidr, twin_prefix


def build_docker_compose_yaml(
    blueprint: Dict[str, Any],
    include_network_nodes: bool = True,
    include_agent_runner: bool = True,
    include_web_twin: bool = False,
) -> str:
    twin_cidr, twin_prefix = compute_safe_docker_subnet(blueprint)
    nodes: List[Dict[str, Any]] = blueprint.get("nodes", []) if include_network_nodes else []
    used_octets = set()

    lines: List[str] = [
        "# Auto-Generated by windows_docker_twin.py",
        "services:",
    ]

    for idx, node in enumerate(nodes, start=1):
        node_id = node["id"]
        orig_ip = node["ip"]
        last_octet = orig_ip.split(".")[-1]
        twin_octet = "254" if last_octet == "1" else last_octet
        used_octets.add(twin_octet)
        docker_ip = f"{twin_prefix}.{twin_octet}"

        raw_hostname = node.get("hostname", node_id)
        hostname = re.sub(r"[^a-zA-Z0-9.-]", "-", raw_hostname).strip("-") or node_id
        role = node.get("role", "workstation")
        os_family = node.get("os", {}).get("os_family", "Unknown")
        risk_level = node.get("security", {}).get("risk_level", "LOW")

        lines.extend(
            [
                f"  twin_{node_id}:",
                "    image: python:3.11-alpine",
                f"    container_name: nettwin_{node_id}_{orig_ip.replace('.', '_')}",
                f"    hostname: {hostname}",
                "    restart: unless-stopped",
                "    volumes:",
                "      - ./twin_service_emulator.py:/app/twin_service_emulator.py:ro",
                "      - ./network_blueprint.json:/app/network_blueprint.json:ro",
                "    environment:",
                f"      TWIN_NODE_ID: \"{node_id}\"",
                f"      TWIN_HOSTNAME: \"{hostname}\"",
                f"      TWIN_ORIGINAL_IP: \"{orig_ip}\"",
                f"      TWIN_DOCKER_IP: \"{docker_ip}\"",
                f"      TWIN_ROLE: \"{role}\"",
                f"      TWIN_OS: \"{os_family}\"",
                f"      TWIN_RISK: \"{risk_level}\"",
                '    command: ["python3", "/app/twin_service_emulator.py"]',
                "    networks:",
                "      twin_lan:",
                f"        ipv4_address: {docker_ip}",
            ]
        )

        open_ports = node.get("open_ports", [])
        if open_ports:
            lines.append("    expose:")
            for p in open_ports:
                lines.append(f'      - "{p["port"]}"')

        lines.append("")

    if include_web_twin:
        web_octet = "20"
        for candidate in ["20", "21", "22", "25", "30", "80"]:
            if candidate not in used_octets:
                web_octet = candidate
                used_octets.add(candidate)
                break
        web_ip = f"{twin_prefix}.{web_octet}"

        lines.extend(
            [
                "  twin_web_target:",
                "    image: python:3.11-alpine",
                "    container_name: twin_web_target",
                "    hostname: web-twin-target",
                "    restart: unless-stopped",
                "    volumes:",
                "      - ./web_twin_target/web_twin_emulator.py:/app/web_twin_emulator.py:ro",
                "      - ./web_twin_target/web_snapshot.json:/app/web_snapshot.json:ro",
                "    environment:",
                '      WEB_TWIN_PORT: "8080"',
                '      WEB_SNAPSHOT_PATH: "/app/web_snapshot.json"',
                '    command: ["python3", "/app/web_twin_emulator.py"]',
                "    networks:",
                "      twin_lan:",
                f"        ipv4_address: {web_ip}",
                "    expose:",
                '      - "8080"',
                "",
            ]
        )

    if include_agent_runner:
        runner_octet = "250"
        for candidate in ["250", "251", "252", "253", "240"]:
            if candidate not in used_octets:
                runner_octet = candidate
                break
        runner_ip = f"{twin_prefix}.{runner_octet}"

        lines.extend(
            [
                "  twin_agent_runner:",
                "    image: python:3.11-alpine",
                "    container_name: twin_agent_runner",
                "    hostname: agent-runner",
                "    restart: unless-stopped",
                "    cap_add:",
                "      - NET_ADMIN",
                "    volumes:",
                "      - ./network_blueprint.json:/app/network_blueprint.json:ro",
                "      - ./twin_evidence:/evidence",
                "    environment:",
                f"      TWIN_RUNNER_IP: \"{runner_ip}\"",
                f"      TWIN_SUBNET_CIDR: \"{twin_cidr}\"",
                '    command: ["sh", "-c", "tail -f /dev/null"]',
                "    networks:",
                "      twin_lan:",
                f"        ipv4_address: {runner_ip}",
                "",
            ]
        )

    lines.extend(
        [
            "networks:",
            "  twin_lan:",
            "    driver: bridge",
            "    internal: true",
            "    ipam:",
            "      config:",
            f"        - subnet: {twin_cidr}",
        ]
    )

    return "\n".join(lines) + "\n"


def get_web_snapshot_meta() -> Optional[Dict[str, Any]]:
    snap_file = os.path.join("web_twin_target", "web_snapshot.json")
    if os.path.exists(snap_file):
        try:
            with open(snap_file, "r", encoding="utf-8") as f:
                s = json.load(f)
            return {
                "base_url": s.get("base_url"),
                "captured_at": s.get("captured_at"),
                "total_routes": s.get("total_routes", 0),
                "total_assets": s.get("total_assets", 0),
                "routes_list": list(s.get("routes", {}).keys()),
                "forms_count": len(s.get("forms", [])),
                "forms": s.get("forms", []),
            }
        except Exception:
            pass
    return None


def build_interactive_dashboard_html(blueprint: Dict[str, Any]) -> str:
    twin_cidr, twin_prefix = compute_safe_docker_subnet(blueprint)
    enriched_bp = json.loads(json.dumps(blueprint))
    enriched_bp["twin_network"] = {
        "subnet_cidr": twin_cidr,
        "runner_ip": f"{twin_prefix}.250",
        "web_twin_ip": f"{twin_prefix}.20",
    }
    for n in enriched_bp.get("nodes", []):
        last_oct = n["ip"].split(".")[-1]
        n["docker_ip"] = f"{twin_prefix}.{'254' if last_oct == '1' else last_oct}"

    blueprint_json = json.dumps(enriched_bp, indent=2)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Digital Twin Simulator — Interactive Web & Network Twin</title>
<style>
  :root {{
    --bg-dark: #0b1120;
    --bg-panel: #111827;
    --bg-card: #1e293b;
    --border: #334155;
    --text-main: #f8fafc;
    --text-muted: #94a3b8;
    --accent: #38bdf8;
    --agent: #a855f7;
    --web: #14b8a6;
    --success: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: var(--bg-dark);
    color: var(--text-main);
    display: flex;
    flex-direction: column;
    height: 100vh;
    overflow: hidden;
  }}
  header {{
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border);
    padding: 0.75rem 1.4rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 0.7rem;
  }}
  .brand h1 {{
    font-size: 1.06rem;
    font-weight: 700;
    color: var(--accent);
  }}
  .badge {{
    padding: 0.22rem 0.65rem;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 600;
    background: rgba(148, 163, 184, 0.15);
    color: #cbd5e1;
    border: 1px solid rgba(148, 163, 184, 0.35);
  }}
  .badge.web-active {{
    background: rgba(20, 184, 166, 0.18);
    color: #5eead4;
    border-color: rgba(20, 184, 166, 0.45);
  }}
  .badge.net-active {{
    background: rgba(56, 189, 248, 0.18);
    color: #7dd3fc;
    border-color: rgba(56, 189, 248, 0.45);
  }}
  .stats-bar {{
    display: flex;
    gap: 1.1rem;
    font-size: 0.82rem;
  }}
  .stat-item span {{ color: var(--text-muted); }}
  .stat-item b {{ color: var(--text-main); margin-left: 0.22rem; }}
  main {{
    display: grid;
    grid-template-columns: 345px 1fr 395px;
    flex: 1;
    overflow: hidden;
  }}
  .sidebar-left, .sidebar-right {{
    background: var(--bg-panel);
    border-right: 1px solid var(--border);
    padding: 0.85rem;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 0.8rem;
  }}
  .sidebar-right {{
    border-right: none;
    border-left: 1px solid var(--border);
  }}
  .panel-box {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.78rem;
  }}
  .panel-title {{
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.65px;
    color: var(--accent);
    margin-bottom: 0.55rem;
    font-weight: 700;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .center-stage {{
    display: flex;
    flex-direction: column;
    background: #090d16;
    overflow: hidden;
    position: relative;
  }}
  .stage-tabs {{
    display: flex;
    background: #0f172a;
    border-bottom: 1px solid var(--border);
    padding: 0.45rem 0.8rem;
    gap: 0.5rem;
    align-items: center;
  }}
  .tab-btn {{
    width: auto;
    padding: 0.4rem 0.9rem;
    font-size: 0.78rem;
    border-radius: 6px;
    background: #1e293b;
    color: #94a3b8;
    border: 1px solid #334155;
  }}
  .tab-btn.active {{
    background: linear-gradient(135deg, #0d9488, #0284c7);
    color: #ffffff;
    border-color: #38bdf8;
  }}
  .canvas-area {{
    position: relative;
    flex: 1;
    background: radial-gradient(circle at center, #131c31 0%, #090d16 100%);
    overflow: hidden;
  }}
  canvas {{
    width: 100%;
    height: 100%;
    display: block;
    cursor: pointer;
  }}
  .browser-preview-area {{
    display: none;
    flex-direction: column;
    flex: 1;
    background: #ffffff;
  }}
  .browser-bar {{
    background: #1e293b;
    padding: 0.45rem 0.75rem;
    display: flex;
    gap: 0.5rem;
    align-items: center;
    border-bottom: 1px solid #334155;
  }}
  .browser-bar span {{
    font-size: 0.74rem;
    color: #2dd4bf;
    font-family: monospace;
    white-space: nowrap;
  }}
  .browser-bar select {{
    padding: 0.3rem 0.5rem;
    font-size: 0.78rem;
    font-family: monospace;
  }}
  .browser-bar button {{
    width: auto;
    padding: 0.32rem 0.75rem;
    font-size: 0.76rem;
  }}
  iframe#twinWebIframe {{
    flex: 1;
    width: 100%;
    border: none;
    background: #ffffff;
  }}
  .sim-controls {{
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }}
  label {{
    font-size: 0.74rem;
    color: var(--text-muted);
    display: block;
    margin-bottom: 0.16rem;
  }}
  select, input, button {{
    width: 100%;
    padding: 0.46rem 0.6rem;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--text-main);
    font-size: 0.81rem;
  }}
  button {{
    cursor: pointer;
    font-weight: 600;
    background: linear-gradient(135deg, #0284c7, #2563eb);
    border: none;
    transition: opacity 0.15s;
  }}
  button:hover {{ opacity: 0.92; }}
  button:disabled {{ opacity: 0.45; cursor: not-allowed; }}
  button.btn-web {{
    background: linear-gradient(135deg, #0d9488, #059669);
  }}
  button.btn-reset {{
    background: #1e293b;
    border: 1px solid #475569;
    font-size: 0.75rem;
    padding: 0.34rem;
  }}
  .log-console {{
    font-family: 'Cascadia Code', Consolas, monospace;
    font-size: 0.73rem;
    background: #050811;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.52rem;
    height: 210px;
    overflow-y: auto;
    line-height: 1.42;
    white-space: pre-wrap;
  }}
  .log-entry {{ margin-bottom: 0.35rem; }}
  .log-ok {{ color: #4ade80; }}
  .log-warn {{ color: #fbbf24; }}
  .log-err {{ color: #f87171; }}
  .log-agent {{ color: #d8b4fe; }}
  .log-web {{ color: #2dd4bf; }}
  .kv-row {{
    display: flex;
    justify-content: space-between;
    font-size: 0.79rem;
    padding: 0.25rem 0;
    border-bottom: 1px dashed rgba(148, 163, 184, 0.15);
  }}
  .kv-row span:first-child {{ color: var(--text-muted); }}
  .kv-row span:last-child {{ font-weight: 600; text-align: right; }}
  .port-tag {{
    display: inline-block;
    background: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.3);
    color: #7dd3fc;
    font-family: monospace;
    font-size: 0.72rem;
    padding: 0.16rem 0.4rem;
    border-radius: 4px;
    margin: 0.16rem 0.16rem 0 0;
  }}
  .agent-event-card {{
    background: rgba(168, 85, 247, 0.1);
    border-left: 3px solid var(--agent);
    padding: 0.45rem;
    border-radius: 4px;
    margin-bottom: 0.4rem;
    font-size: 0.74rem;
  }}
  .agent-event-card.failed {{
    border-left-color: var(--danger);
    background: rgba(239, 68, 68, 0.1);
  }}
  .agent-event-card .cmd {{
    font-family: monospace;
    color: #cbd5e1;
    margin-top: 0.16rem;
    word-break: break-all;
  }}
  .legend {{
    position: absolute;
    bottom: 14px;
    left: 14px;
    background: rgba(15, 23, 42, 0.9);
    border: 1px solid var(--border);
    padding: 0.48rem 0.78rem;
    border-radius: 8px;
    display: none;
    gap: 0.85rem;
    font-size: 0.72rem;
  }}
  .legend-dot {{
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    margin-right: 5px;
  }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>DIGITAL TWIN SIMULATOR</h1>
    <span class="badge" id="modeBadge">AWAITING TARGET SELECTION</span>
  </div>
  <div class="stats-bar">
    <div class="stat-item"><span>Active Mode:</span><b id="statMode">None</b></div>
    <div class="stat-item"><span>Target:</span><b id="statTarget" style="color:#2dd4bf">Not Selected</b></div>
    <div class="stat-item"><span>Executions:</span><b id="statAgentActions" style="color:#d8b4fe">0</b></div>
  </div>
</header>

<main>
  <section class="sidebar-left">
    <!-- STEP 1: DEFINE TARGET FIRST -->
    <div class="panel-box" style="border-color:#0d9488;">
      <div class="panel-title" style="color:#2dd4bf;">1. Select Target & Twin Type</div>
      <div class="sim-controls">
        <div>
          <label>Simulation Environment Type</label>
          <select id="twinModeSelect">
            <option value="web">Web Digital Twin (Full Interactive Site)</option>
            <option value="network">Network Digital Twin (LAN Infrastructure)</option>
          </select>
        </div>
        <div id="webTargetInputGroup">
          <label>Target Website URL</label>
          <input type="text" id="targetWebUrlInput" value="https://ibrahim06.dev" placeholder="https://example.com" />
        </div>
        <button id="deployTargetBtn" class="btn-web">Initialize & Deploy Target</button>
        <button id="clearCanvasBtn" class="btn-reset">Reset / Clear Canvas</button>
      </div>
    </div>

    <!-- STEP 2: EXECUTE SIMULATION -->
    <div class="panel-box" id="step2Panel" style="opacity:0.5; pointer-events:none;">
      <div class="panel-title">2. Execute Simulation</div>
      <div class="sim-controls">
        <div>
          <label>Target Endpoint / Node</label>
          <select id="dstSelect"></select>
        </div>
        <div>
          <label>Simulation Action</label>
          <select id="actionSelect"></select>
        </div>
        <button id="runSimBtn">Execute Live Simulation</button>
      </div>
    </div>

    <div class="panel-box" style="flex:1; display:flex; flex-direction:column;">
      <div class="panel-title">Execution Output Console</div>
      <div class="log-console" id="logConsole" style="flex:1;"></div>
    </div>
  </section>

  <!-- CENTER STAGE: TOPOLOGY CANVAS + INTERACTIVE CLONED WEBSITE PREVIEW -->
  <section class="center-stage">
    <div class="stage-tabs" id="stageTabs" style="display:none;">
      <button class="tab-btn active" id="tabTopologyBtn" onclick="switchCenterTab('topology')">1. Architecture & Packet Flow</button>
      <button class="tab-btn" id="tabWebsiteBtn" onclick="switchCenterTab('website')">2. Interactive Cloned Website (Live Replica)</button>
    </div>

    <div class="canvas-area" id="topologyContainer">
      <canvas id="topoCanvas"></canvas>
      <div class="legend" id="canvasLegend"></div>
    </div>

    <div class="browser-preview-area" id="websitePreviewContainer">
      <div class="browser-bar">
        <span>TWIN REPLICA URL:</span>
        <select id="previewRouteSelect" onchange="navigateTwinPreview(this.value)"></select>
        <button class="btn-web" onclick="reloadTwinPreview()">Reload Replica</button>
        <button onclick="window.open('/twin/preview/', '_blank')">Open in Full Tab ↗</button>
      </div>
      <iframe id="twinWebIframe" src="about:blank"></iframe>
    </div>
  </section>

  <section class="sidebar-right">
    <div class="panel-box">
      <div class="panel-title">
        <span>Live Execution Stream</span>
        <span style="font-size:0.7rem;color:#d8b4fe;">DOCKER TWIN</span>
      </div>
      <div id="agentFeed" style="max-height:190px;overflow-y:auto;">
        <span style="color:#94a3b8;font-size:0.78rem;">Select a target in Step 1 to begin.</span>
      </div>
    </div>
    <div class="panel-box">
      <div class="panel-title">Node / Endpoint Inspector</div>
      <div id="nodeDetails" style="color:#94a3b8;font-size:0.8rem;">Nothing deployed on canvas yet.</div>
    </div>
    <div class="panel-box">
      <div class="panel-title" id="portsPanelTitle">Endpoints / Ports</div>
      <div id="nodePorts" style="color:#94a3b8;font-size:0.8rem;">-</div>
    </div>
    <div class="panel-box" style="flex:1;">
      <div class="panel-title">Simulation Telemetry</div>
      <div id="nodeVulns" style="color:#94a3b8;font-size:0.8rem;">-</div>
    </div>
  </section>
</main>

<script>
const BLUEPRINT = {blueprint_json};
let CURRENT_ENV_ID = null;
let ACTIVE_MODE = null; // null | 'web' | 'network'

let ALL_NODES = [];
let ALL_LINKS = [];
let selectedNode = null;
let packets = [];
let seenEvidenceIds = new Set();

const canvas = document.getElementById('topoCanvas');
const ctx = canvas.getContext('2d');
let width = 800, height = 600;

function switchCenterTab(tabName) {{
  const topoDiv = document.getElementById('topologyContainer');
  const webDiv = document.getElementById('websitePreviewContainer');
  const btnTopo = document.getElementById('tabTopologyBtn');
  const btnWeb = document.getElementById('tabWebsiteBtn');

  if (tabName === 'website') {{
    topoDiv.style.display = 'none';
    webDiv.style.display = 'flex';
    btnTopo.classList.remove('active');
    btnWeb.classList.add('active');
    const iframe = document.getElementById('twinWebIframe');
    if (iframe.src === 'about:blank') {{
      iframe.src = '/twin/preview/';
    }}
  }} else {{
    webDiv.style.display = 'none';
    topoDiv.style.display = 'block';
    btnWeb.classList.remove('active');
    btnTopo.classList.add('active');
    resizeCanvas();
  }}
}}

function navigateTwinPreview(routePath) {{
  const clean = routePath.startsWith('/') ? routePath.slice(1) : routePath;
  document.getElementById('twinWebIframe').src = '/twin/preview/' + clean;
}}

function reloadTwinPreview() {{
  const iframe = document.getElementById('twinWebIframe');
  iframe.src = '/twin/preview/?t=' + Date.now();
}}

function resizeCanvas() {{
  width = canvas.parentElement.clientWidth || 800;
  height = canvas.parentElement.clientHeight || 600;
  canvas.width = width;
  canvas.height = height;
  layoutNodes();
}}

function clearSimulationCanvas() {{
  ACTIVE_MODE = null;
  CURRENT_ENV_ID = null;
  ALL_NODES = [];
  ALL_LINKS = [];
  selectedNode = null;
  packets = [];

  switchCenterTab('topology');
  document.getElementById('stageTabs').style.display = 'none';
  document.getElementById('twinWebIframe').src = 'about:blank';
  document.getElementById('modeBadge').textContent = 'AWAITING TARGET SELECTION';
  document.getElementById('modeBadge').className = 'badge';
  document.getElementById('statMode').textContent = 'None';
  document.getElementById('statTarget').textContent = 'Not Selected';
  document.getElementById('step2Panel').style.opacity = '0.5';
  document.getElementById('step2Panel').style.pointerEvents = 'none';
  document.getElementById('canvasLegend').style.display = 'none';
  document.getElementById('nodeDetails').innerHTML = 'Nothing deployed on canvas yet.';
  document.getElementById('nodePorts').innerHTML = '-';
  document.getElementById('nodeVulns').innerHTML = '-';
  logMsg('Canvas cleared. Select Network or Web target in Step 1 to begin.', 'log-warn');
}}

function renderWebTopology(webMeta) {{
  ACTIVE_MODE = 'web';
  ALL_NODES = [];
  ALL_LINKS = [];

  const runnerIp = BLUEPRINT.twin_network?.runner_ip || '10.250.1.250';
  const webIp = BLUEPRINT.twin_network?.web_twin_ip || '10.250.1.20';

  const agentNode = {{
    id: 'web_agent_runner',
    role: 'agent_runner',
    label: 'AI Agent Runner',
    sublabel: runnerIp,
    docker_ip: runnerIp,
    hostname: 'twin_agent_runner',
    details: 'Isolated Web Audit & Discovery Sandbox'
  }};

  const webGatewayNode = {{
    id: 'web_twin_gateway',
    role: 'web_gateway',
    label: 'Web Twin Server',
    sublabel: `${{webIp}}:8080`,
    docker_ip: webIp,
    hostname: webMeta.base_url,
    routes: webMeta.routes_list || ['/'],
    forms: webMeta.forms || [],
    details: `Full-Fidelity Replica for ${{webMeta.base_url}} (${{webMeta.total_assets || 0}} assets)`
  }};

  ALL_NODES.push(agentNode, webGatewayNode);
  ALL_LINKS.push({{ source: 'web_agent_runner', target: 'web_twin_gateway', type: 'agent_to_web' }});

  const routes = webMeta.routes_list || ['/'];
  const previewSel = document.getElementById('previewRouteSelect');
  previewSel.innerHTML = '';

  routes.forEach((routePath, i) => {{
    const rId = `route_node_${{i}}`;
    ALL_NODES.push({{
      id: rId,
      role: 'web_route',
      label: `GET ${{routePath}}`,
      sublabel: '200 OK (Cloned)',
      docker_ip: webIp,
      route_path: routePath,
      hostname: `${{webMeta.base_url}}${{routePath}}`,
      details: `Cloned HTML Page served at http://${{webIp}}:8080${{routePath}}`
    }});
    ALL_LINKS.push({{ source: 'web_twin_gateway', target: rId, type: 'route_link' }});
    previewSel.add(new Option(`http://twin-replica${{routePath}}`, routePath));
  }});

  const forms = webMeta.forms || [];
  forms.forEach((formObj, idx) => {{
    const fId = `form_node_${{idx}}`;
    const inputsCount = (formObj.inputs || []).length;
    ALL_NODES.push({{
      id: fId,
      role: 'web_form',
      label: `${{formObj.method || 'GET'}} Form #${{idx + 1}}`,
      sublabel: `${{inputsCount}} Input Field(s)`,
      docker_ip: webIp,
      form_data: formObj,
      hostname: `Form on ${{formObj.found_on || '/'}}`,
      details: `Interactive HTML Form discovered on ${{formObj.found_on || '/'}}`
    }});
    ALL_LINKS.push({{ source: 'web_twin_gateway', target: fId, type: 'form_link' }});
  }});

  const dstSel = document.getElementById('dstSelect');
  dstSel.innerHTML = '';
  dstSel.add(new Option(`[FULL SITE] ${{webMeta.base_url}} (${{webIp}}:8080)`, 'web_twin_gateway'));
  routes.forEach((r, i) => dstSel.add(new Option(`[ROUTE] GET ${{r}}`, `route_node_${{i}}`)));

  const actSel = document.getElementById('actionSelect');
  actSel.innerHTML = `
    <option value="web_full_audit">Full Web Twin Simulation & Open Live Site</option>
    <option value="web_manifest">Fetch Web Twin Manifest (/__twin_manifest__)</option>
    <option value="web_headers">Audit HTTP Security Headers & HTML</option>
    <option value="web_forms">Inspect Captured Forms & Input Vectors</option>
  `;

  document.getElementById('stageTabs').style.display = 'flex';
  document.getElementById('modeBadge').textContent = 'WEB DIGITAL TWIN ACTIVE';
  document.getElementById('modeBadge').className = 'badge web-active';
  document.getElementById('statMode').textContent = 'Web Replica';
  document.getElementById('statTarget').textContent = webMeta.base_url;
  document.getElementById('step2Panel').style.opacity = '1';
  document.getElementById('step2Panel').style.pointerEvents = 'auto';

  const legend = document.getElementById('canvasLegend');
  legend.style.display = 'flex';
  legend.innerHTML = `
    <div><span class="legend-dot" style="background:#a855f7"></span>Agent Runner</div>
    <div><span class="legend-dot" style="background:#14b8a6"></span>Web Twin (:8080)</div>
    <div><span class="legend-dot" style="background:#38bdf8"></span>Cloned Route</div>
    <div><span class="legend-dot" style="background:#f59e0b"></span>HTML Form Surface</div>
  `;

  layoutNodes();
  selectNode(webGatewayNode);
}}

function renderNetworkTopology() {{
  ACTIVE_MODE = 'network';
  ALL_NODES = [];
  ALL_LINKS = [];

  const runnerIp = BLUEPRINT.twin_network?.runner_ip || '10.250.1.250';
  const agentNode = {{
    id: 'agent_runner',
    role: 'agent_runner',
    label: 'Agent Runner',
    sublabel: runnerIp,
    docker_ip: runnerIp,
    hostname: 'twin_agent_runner',
    details: 'Isolated Network Execution Sandbox'
  }};
  ALL_NODES.push(agentNode);

  (BLUEPRINT.nodes || []).forEach(n => {{
    ALL_NODES.push({{
      ...n,
      label: n.hostname,
      sublabel: n.docker_ip || n.ip,
      details: `${{n.os?.os_Detail || 'LAN Host'}}`
    }});
  }});

  ALL_LINKS = [...(BLUEPRINT.links || [])];
  const gw = (BLUEPRINT.nodes || []).find(n => n.role === 'router') || (BLUEPRINT.nodes || [])[0];
  if (gw) {{
    ALL_LINKS.push({{ source: 'agent_runner', target: gw.id, type: 'agent_to_net' }});
  }}

  const dstSel = document.getElementById('dstSelect');
  dstSel.innerHTML = '';
  (BLUEPRINT.nodes || []).forEach(n => {{
    dstSel.add(new Option(`[HOST] ${{n.hostname}} (${{n.docker_ip || n.ip}})`, n.id));
  }});

  const actSel = document.getElementById('actionSelect');
  actSel.innerHTML = `
    <option value="net_ping">ICMP Echo Connectivity Probe (Ping)</option>
    <option value="net_ports">TCP Service Banner Check</option>
  `;

  switchCenterTab('topology');
  document.getElementById('stageTabs').style.display = 'none';
  document.getElementById('modeBadge').textContent = 'NETWORK DIGITAL TWIN ACTIVE';
  document.getElementById('modeBadge').className = 'badge net-active';
  document.getElementById('statMode').textContent = 'Network LAN';
  document.getElementById('statTarget').textContent = BLUEPRINT.twin_network?.subnet_cidr || '10.250.1.0/24';
  document.getElementById('step2Panel').style.opacity = '1';
  document.getElementById('step2Panel').style.pointerEvents = 'auto';

  const legend = document.getElementById('canvasLegend');
  legend.style.display = 'flex';
  legend.innerHTML = `
    <div><span class="legend-dot" style="background:#a855f7"></span>Agent Runner</div>
    <div><span class="legend-dot" style="background:#38bdf8"></span>Router / Gateway</div>
    <div><span class="legend-dot" style="background:#22c55e"></span>LAN Host</div>
  `;

  layoutNodes();
  if (ALL_NODES.length > 1) selectNode(ALL_NODES[1]);
}}

function layoutNodes() {{
  if (ALL_NODES.length === 0) return;

  if (ACTIVE_MODE === 'web') {{
    const agent = ALL_NODES.find(n => n.role === 'agent_runner');
    const gw = ALL_NODES.find(n => n.role === 'web_gateway');
    const children = ALL_NODES.filter(n => n.role === 'web_route' || n.role === 'web_form');

    if (agent) {{ agent.x = width * 0.2; agent.y = height * 0.5; }}
    if (gw) {{ gw.x = width * 0.5; gw.y = height * 0.5; }}

    const stepY = height / (children.length + 1);
    children.forEach((c, idx) => {{
      c.x = width * 0.8;
      c.y = stepY * (idx + 1);
    }});
  }} else {{
    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.34;
    const gw = ALL_NODES.find(n => n.role === 'router') || ALL_NODES[1] || ALL_NODES[0];
    const others = ALL_NODES.filter(n => n !== gw);
    if (gw) {{ gw.x = cx; gw.y = cy; }}
    others.forEach((n, idx) => {{
      const angle = (2 * Math.PI * idx) / Math.max(1, others.length) - Math.PI / 2;
      n.x = cx + radius * Math.cos(angle);
      n.y = cy + radius * Math.sin(angle);
    }});
  }}
}}

function nodeColor(node) {{
  if (node.role === 'agent_runner') return '#a855f7';
  if (node.role === 'web_gateway') return '#14b8a6';
  if (node.role === 'web_route') return '#38bdf8';
  if (node.role === 'web_form') return '#f59e0b';
  if (node.role === 'router') return '#38bdf8';
  return '#22c55e';
}}

function logMsg(text, cls = '') {{
  const box = document.getElementById('logConsole');
  const div = document.createElement('div');
  div.className = 'log-entry ' + cls;
  const ts = new Date().toLocaleTimeString();
  div.textContent = `[${{ts}}] ${{text}}`;
  box.prepend(div);
}}

function selectNode(node) {{
  selectedNode = node;
  if (!node) return;
  const col = nodeColor(node);
  document.getElementById('nodeDetails').innerHTML = `
    <div class="kv-row"><span>Component</span><span style="color:${{col}}">${{node.label}}</span></div>
    <div class="kv-row"><span>Role</span><span>${{node.role.toUpperCase()}}</span></div>
    <div class="kv-row"><span>Twin IP</span><span style="color:#38bdf8">${{node.docker_ip || node.ip}}</span></div>
    <div class="kv-row"><span>Target</span><span>${{node.hostname}}</span></div>
  `;

  if (node.role === 'web_gateway') {{
    document.getElementById('portsPanelTitle').textContent = 'Captured Routes & Forms';
    const rTags = (node.routes || []).map(r => `<span class="port-tag" style="border-color:#14b8a6;color:#5eead4;">GET ${{r}}</span>`).join('');
    document.getElementById('nodePorts').innerHTML = rTags || 'None';
    document.getElementById('nodeVulns').innerHTML = `<div style="color:#5eead4;font-size:0.78rem;line-height:1.45;">${{node.details}}<br/>Forms Detected: <b>${{(node.forms || []).length}}</b><br/><button class="btn-web" style="margin-top:0.5rem;" onclick="switchCenterTab('website')">Open Cloned Website Now ↗</button></div>`;
  }} else if (node.role === 'web_form') {{
    document.getElementById('portsPanelTitle').textContent = 'Form Input Fields';
    const inputs = (node.form_data?.inputs || []).map(inp => `<span class="port-tag" style="border-color:#f59e0b;color:#fcd34d;">type=${{inp.type}} name="${{inp.name || 'unnamed'}}"</span>`).join('');
    document.getElementById('nodePorts').innerHTML = inputs || 'No inputs';
    document.getElementById('nodeVulns').innerHTML = `<div style="color:#fcd34d;font-size:0.78rem;">Method: <b>${{node.form_data?.method}}</b> | Found on: <b>${{node.form_data?.found_on}}</b></div>`;
  }} else {{
    document.getElementById('portsPanelTitle').textContent = 'Details / Ports';
    const ports = node.open_ports || [];
    document.getElementById('nodePorts').innerHTML = ports.length
      ? ports.map(p => `<span class="port-tag">${{p.port}}/${{p.service}}</span>`).join('')
      : `<span style="color:#cbd5e1;font-size:0.78rem;">${{node.details || 'Active Twin Component'}}</span>`;
    document.getElementById('nodeVulns').innerHTML = `<div style="color:#94a3b8;font-size:0.78rem;">Isolated inside Docker subnet <code>10.250.1.0/24</code></div>`;
  }}
}}

function spawnPacket(srcNode, dstNode, color, labelText, onArrive) {{
  if (!srcNode || !dstNode) return;
  packets.push({{
    x: srcNode.x,
    y: srcNode.y,
    tx: dstNode.x,
    ty: dstNode.y,
    progress: 0,
    color: color,
    label: labelText || '',
    onArrive: onArrive
  }});
}}

function draw() {{
  ctx.clearRect(0, 0, width, height);

  if (!ACTIVE_MODE || ALL_NODES.length === 0) {{
    ctx.fillStyle = '#334155';
    ctx.font = 'bold 16px sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('NO TARGET DEPLOYED YET', width / 2, height / 2 - 12);
    ctx.fillStyle = '#64748b';
    ctx.font = '13px sans-serif';
    ctx.fillText('Choose Web Twin (URL) or Network Twin in Step 1 on the left to initialize.', width / 2, height / 2 + 14);
    requestAnimationFrame(draw);
    return;
  }}

  const nodeMap = Object.fromEntries(ALL_NODES.map(n => [n.id, n]));

  ALL_LINKS.forEach(l => {{
    const s = nodeMap[l.source];
    const t = nodeMap[l.target];
    if (!s || !t) return;
    ctx.beginPath();
    ctx.moveTo(s.x, s.y);
    ctx.lineTo(t.x, t.y);
    ctx.strokeStyle = l.type === 'agent_to_web' ? '#a855f7' : l.type === 'route_link' ? '#0d9488' : l.type === 'form_link' ? '#d97706' : '#334155';
    ctx.lineWidth = 2.5;
    if (l.type && l.type.startsWith('agent_')) ctx.setLineDash([6, 6]);
    else ctx.setLineDash([]);
    ctx.stroke();
    ctx.setLineDash([]);
  }});

  for (let i = packets.length - 1; i >= 0; i--) {{
    const p = packets[i];
    p.progress += 0.022;
    const cx = p.x + (p.tx - p.x) * p.progress;
    const cy = p.y + (p.ty - p.y) * p.progress;

    ctx.beginPath();
    ctx.arc(cx, cy, 7.5, 0, Math.PI * 2);
    ctx.fillStyle = p.color;
    ctx.shadowColor = p.color;
    ctx.shadowBlur = 16;
    ctx.fill();
    ctx.shadowBlur = 0;

    if (p.label) {{
      ctx.fillStyle = '#f8fafc';
      ctx.font = 'bold 10px monospace';
      ctx.textAlign = 'center';
      ctx.fillText(p.label, cx, cy - 12);
    }}

    if (p.progress >= 1) {{
      packets.splice(i, 1);
      if (p.onArrive) p.onArrive();
    }}
  }}

  ALL_NODES.forEach(n => {{
    const isSel = selectedNode && selectedNode.id === n.id;
    const col = nodeColor(n);

    ctx.beginPath();
    ctx.arc(n.x, n.y, isSel ? 28 : 23, 0, Math.PI * 2);
    ctx.fillStyle = '#0f172a';
    ctx.fill();
    ctx.lineWidth = isSel ? 4 : 2.5;
    ctx.strokeStyle = col;
    ctx.stroke();

    ctx.fillStyle = col;
    ctx.font = 'bold 10px sans-serif';
    ctx.textAlign = 'center';
    const badgeTxt = n.role === 'agent_runner' ? 'AGENT'
      : n.role === 'web_gateway' ? 'WEB'
      : n.role === 'web_route' ? 'ROUTE'
      : n.role === 'web_form' ? 'FORM'
      : n.role === 'router' ? 'GW' : 'HOST';
    ctx.fillText(badgeTxt, n.x, n.y + 4);

    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 12px monospace';
    ctx.fillText(n.label, n.x, n.y + 42);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '11px sans-serif';
    ctx.fillText(n.sublabel || '', n.x, n.y + 56);
  }});

  requestAnimationFrame(draw);
}}

canvas.addEventListener('click', (e) => {{
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left;
  const my = e.clientY - rect.top;
  const clicked = ALL_NODES.find(n => Math.hypot(n.x - mx, n.y - my) <= 30);
  if (clicked) selectNode(clicked);
}});

document.getElementById('twinModeSelect').addEventListener('change', (e) => {{
  const isWeb = e.target.value === 'web';
  document.getElementById('webTargetInputGroup').style.display = isWeb ? 'block' : 'none';
}});

document.getElementById('clearCanvasBtn').addEventListener('click', clearSimulationCanvas);

// STEP 1: Initialize & Deploy Selected Target
document.getElementById('deployTargetBtn').addEventListener('click', async () => {{
  const btn = document.getElementById('deployTargetBtn');
  const mode = document.getElementById('twinModeSelect').value;
  const targetUrl = document.getElementById('targetWebUrlInput').value.trim();

  btn.disabled = true;
  btn.textContent = 'Crawling & Building Replica...';
  logMsg(`Step 1: Capturing full website & deploying [${{mode.toUpperCase()}}] Twin...`, 'log-web');

  try {{
    const res = await fetch('/twin/spin-up', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        workspace_id: 'ui-workspace',
        run_id: 'ui-run',
        mode: mode,
        scan_now: false,
        web_url: mode === 'web' ? targetUrl : null,
        max_web_pages: 15
      }})
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Spin-up failed');

    CURRENT_ENV_ID = data.environment_id;
    if (mode === 'web' && data.web_twin_meta) {{
      renderWebTopology(data.web_twin_meta);
      document.getElementById('twinWebIframe').src = '/twin/preview/?t=' + Date.now();
      logMsg(`Web Twin Ready! Captured ${{data.web_twin_meta.total_routes}} route(s) & ${{data.web_twin_meta.total_assets}} asset(s). Switch to Tab 2 to browse the cloned site!`, 'log-ok');
    }} else {{
      renderNetworkTopology();
      logMsg(`Network Twin Ready (${{data.active_nodes.length}} containers active).`, 'log-ok');
    }}
  }} catch (err) {{
    logMsg(`Error: ${{err.message}}`, 'log-err');
  }} finally {{
    btn.disabled = false;
    btn.textContent = 'Initialize & Deploy Target';
  }}
}});

// STEP 2: Execute Live Simulation
document.getElementById('runSimBtn').addEventListener('click', async () => {{
  const btn = document.getElementById('runSimBtn');
  const action = document.getElementById('actionSelect').value;
  const dstId = document.getElementById('dstSelect').value;
  const dstNode = ALL_NODES.find(n => n.id === dstId) || ALL_NODES[1];

  if (!CURRENT_ENV_ID || !dstNode) {{
    logMsg('Initialize a target in Step 1 first!', 'log-warn');
    return;
  }}

  btn.disabled = true;

  if (ACTIVE_MODE === 'web') {{
    switchCenterTab('topology');
    const agent = ALL_NODES.find(n => n.role === 'agent_runner');
    const gw = ALL_NODES.find(n => n.role === 'web_gateway');
    const webIp = gw.docker_ip;
    const leafNodes = ALL_NODES.filter(n => n.role === 'web_route' || n.role === 'web_form');

    let cmd = '';
    let role = 'assessment';
    let pktLabel = 'HTTP AUDIT';

    if (action === 'web_manifest') {{
      role = 'discovery';
      pktLabel = 'GET /__twin_manifest__';
      cmd = `python3 -c "import urllib.request; print(urllib.request.urlopen('http://${{webIp}}:8080/__twin_manifest__').read().decode())"`;
    }} else if (action === 'web_headers') {{
      role = 'assessment';
      pktLabel = 'HEADER AUDIT';
      cmd = `python3 -c "import urllib.request, json; r = urllib.request.urlopen('http://${{webIp}}:8080/'); hdrs = dict(r.headers); sec = {{k: hdrs.get(k, 'MISSING') for k in ['Content-Security-Policy','Strict-Transport-Security','X-Frame-Options','X-Content-Type-Options','Server']}}; print(json.dumps({{'status': r.status, 'security_headers': sec}}, indent=2))"`;
    }} else if (action === 'web_forms') {{
      role = 'assessment';
      pktLabel = 'FORM PROBE';
      cmd = `python3 -c "import urllib.request, json; m = json.loads(urllib.request.urlopen('http://${{webIp}}:8080/__twin_manifest__').read().decode()); print(json.dumps({{'forms_audited': m.get('discovered_forms')}}, indent=2))"`;
    }} else {{
      role = 'full_web_audit';
      pktLabel = 'FULL WEB AUDIT';
      cmd = `python3 -c "import urllib.request, json; m = json.loads(urllib.request.urlopen('http://${{webIp}}:8080/__twin_manifest__').read().decode()); r = urllib.request.urlopen('http://${{webIp}}:8080/'); hdrs = dict(r.headers); sec = {{k: hdrs.get(k, 'MISSING') for k in ['Content-Security-Policy','Strict-Transport-Security','X-Frame-Options','X-Content-Type-Options']}}; print(json.dumps({{'target': m.get('original_target'), 'routes': m.get('discovered_paths'), 'forms_count': len(m.get('discovered_forms', [])), 'security_headers': sec}}, indent=2))"`;
    }}

    logMsg(`Executing [${{pktLabel}}] on Web Twin (${{webIp}}:8080)...`, 'log-agent');

    spawnPacket(agent, gw, '#a855f7', pktLabel, () => {{
      const targets = dstNode.id === 'web_twin_gateway' ? leafNodes : [dstNode];
      targets.forEach((leaf, idx) => {{
        setTimeout(() => {{
          const col = leaf.role === 'web_form' ? '#f59e0b' : '#14b8a6';
          spawnPacket(gw, leaf, col, leaf.label, () => {{
            selectNode(leaf);
            spawnPacket(leaf, gw, '#22c55e', '200 OK', () => {{
              if (idx === targets.length - 1) {{
                spawnPacket(gw, agent, '#22c55e', 'AUDIT COMPLETE', () => {{
                  if (action === 'web_full_audit') {{
                    logMsg('Simulation complete! Switching to Interactive Cloned Website Preview...', 'log-web');
                    setTimeout(() => switchCenterTab('website'), 600);
                  }}
                }});
              }}
            }});
          }});
        }}, idx * 250);
      }});
    }});

    try {{
      const res = await fetch('/twin/execute', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          workspace_id: 'ui-workspace',
          run_id: 'ui-run',
          task_id: `web-sim-${{Date.now()}}`,
          environment_id: CURRENT_ENV_ID,
          environment_kind: 'TWIN',
          agent_role: role,
          command: cmd,
          scope: {{ allowed_ips: [webIp], allowed_ports: [8080] }}
        }})
      }});
      const result = await res.json();
      if (!res.ok) throw new Error(result.detail || 'Execution failed');
      logMsg(`Web Twin Result (exit=${{result.exit_code}}):\n${{result.stdout}}`, result.exit_code === 0 ? 'log-ok' : 'log-err');
      await pollLiveAgentTelemetry();
    }} catch (err) {{
      logMsg(`Simulation Error: ${{err.message}}`, 'log-err');
    }} finally {{
      btn.disabled = false;
    }}
  }} else {{
    const agent = ALL_NODES.find(n => n.role === 'agent_runner');
    const targetIp = dstNode.docker_ip || dstNode.ip;
    const cmd = action === 'net_ping'
      ? `ping -c 2 ${{targetIp}}`
      : `python3 -c "import socket; s=socket.socket(); s.settimeout(2); print('OPEN' if s.connect_ex(('${{targetIp}}', 80))==0 else 'CLOSED')"`;

    logMsg(`Executing [${{action.toUpperCase()}}] -> ${{targetIp}}...`, 'log-agent');
    spawnPacket(agent, dstNode, '#38bdf8', 'PROBE', () => {{
      spawnPacket(dstNode, agent, '#22c55e', 'REPLY', () => selectNode(dstNode));
    }});

    try {{
      const res = await fetch('/twin/execute', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          workspace_id: 'ui-workspace',
          run_id: 'ui-run',
          task_id: `net-sim-${{Date.now()}}`,
          environment_id: CURRENT_ENV_ID,
          environment_kind: 'TWIN',
          agent_role: 'network_probe',
          command: cmd,
          scope: {{ allowed_ips: [targetIp], allowed_ports: [] }}
        }})
      }});
      const result = await res.json();
      logMsg(`Network Result (exit=${{result.exit_code}}):\n${{result.stdout}}`, result.exit_code === 0 ? 'log-ok' : 'log-err');
      await pollLiveAgentTelemetry();
    }} catch (err) {{
      logMsg(`Error: ${{err.message}}`, 'log-err');
    }} finally {{
      btn.disabled = false;
    }}
  }}
}});

async function pollLiveAgentTelemetry() {{
  try {{
    const res = await fetch('/twin/live-state');
    if (!res.ok) return;
    const data = await res.json();
    document.getElementById('statAgentActions').textContent = data.total_executions || 0;

    const events = data.recent_executions || [];
    const feedEl = document.getElementById('agentFeed');
    if (events.length > 0) {{
      feedEl.innerHTML = events.map(ev => {{
        const failed = ev.exit_code !== 0;
        return `
          <div class="agent-event-card ${{failed ? 'failed' : ''}}">
            <div style="display:flex;justify-content:space-between;font-weight:700;">
              <span style="color:#d8b4fe;">[${{ev.agent_role.toUpperCase()}}]</span>
              <span style="color:${{failed ? '#f87171' : '#4ade80'}};">${{failed ? 'FAILED' : 'DONE'}}</span>
            </div>
            <div class="cmd">$ ${{ev.command}}</div>
          </div>
        `;
      }}).join('');
    }}

    events.slice().reverse().forEach(ev => {{
      if (!seenEvidenceIds.has(ev.evidence_id)) {{
        seenEvidenceIds.add(ev.evidence_id);
        if (ACTIVE_MODE === 'web') {{
          const agent = ALL_NODES.find(n => n.role === 'agent_runner');
          const gw = ALL_NODES.find(n => n.role === 'web_gateway');
          if (agent && gw) spawnPacket(agent, gw, '#a855f7', ev.agent_role.toUpperCase(), null);
        }}
      }}
    }});
  }} catch (e) {{}}
}}

window.addEventListener('resize', resizeCanvas);
resizeCanvas();
clearSimulationCanvas();
draw();
pollLiveAgentTelemetry();
setInterval(pollLiveAgentTelemetry, 2500);
</script>
</body>
</html>
"""


def cleanup_stale_twin_resources(docker_client, compose_base_cmd: List[str], compose_path: str) -> None:
    """Removes any leftover Twin containers or overlapping twin_lan networks from previous runs."""
    try:
        subprocess.run(
            [*compose_base_cmd, "-f", compose_path, "down", "--remove-orphans"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception:
        pass

    try:
        for c in docker_client.containers.list(all=True):
            if c.name in ("twin_agent_runner", "twin_web_target") or c.name.startswith("nettwin_"):
                try:
                    c.remove(force=True)
                except Exception:
                    pass
    except Exception:
        pass

    try:
        for net in docker_client.networks.list():
            if net.name.endswith("twin_lan"):
                try:
                    net.remove()
                except Exception:
                    pass
    except Exception:
        pass


def start_agent_runtime_gateway(
    bp_path: str,
    compose_path: str,
    compose_base_cmd: List[str],
    api_port: int = 8090,
) -> None:
    try:
        import docker
        import uvicorn
        from fastapi import FastAPI, HTTPException, Request
        from fastapi.responses import HTMLResponse, Response
        from pydantic import BaseModel
    except ImportError as exc:
        print(f"[!] Missing dependency for Agent API ({exc}). Install with: pip install fastapi uvicorn docker pydantic")
        return

    try:
        docker_client = docker.from_env()
    except Exception as exc:
        print("[!] ERROR: Docker Engine is not running! Please start Docker Desktop first and try again.")
        print(f"    Details: {exc}")
        return

    app = FastAPI(title="Network & Web Digital Twin Agent Runtime Gateway", version="2.2.0")
    evidence_dir = os.path.abspath("twin_evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    runner_name = "twin_agent_runner"

    class SpinUpRequest(BaseModel):
        workspace_id: str = "ibrahim06-ws"
        run_id: str = "run-001"
        mode: str = "web"
        scan_now: bool = False
        subnet: str | None = None
        web_url: str | None = None
        max_web_pages: int = 15

    class WebCrawlRequest(BaseModel):
        target_url: str
        max_pages: int = 15
        deploy_immediately: bool = True

    class ScopeRule(BaseModel):
        allowed_ips: List[str]
        allowed_ports: List[int] = []

    class ExecuteActionRequest(BaseModel):
        workspace_id: str = "ibrahim06-ws"
        run_id: str = "run-001"
        task_id: str
        environment_id: str
        environment_kind: str = "TWIN"
        agent_role: str
        command: str
        scope: ScopeRule

    class NodeControlRequest(BaseModel):
        environment_id: str
        container_name: str
        action: str

    def enforce_runner_scope(scope: ScopeRule) -> None:
        runner = docker_client.containers.get(runner_name)
        runner.exec_run("iptables -F OUTPUT")
        runner.exec_run("iptables -A OUTPUT -o lo -j ACCEPT")
        runner.exec_run("iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT")
        for ip in scope.allowed_ips:
            if scope.allowed_ports:
                ports_csv = ",".join(str(p) for p in scope.allowed_ports)
                runner.exec_run(f"iptables -A OUTPUT -p tcp -d {ip} -m multiport --dports {ports_csv} -j ACCEPT")
                runner.exec_run(f"iptables -A OUTPUT -p icmp -d {ip} -j ACCEPT")
            else:
                runner.exec_run(f"iptables -A OUTPUT -d {ip} -j ACCEPT")
        runner.exec_run("iptables -A OUTPUT -j DROP")

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    def serve_live_dashboard():
        if os.path.exists(bp_path):
            with open(bp_path, "r", encoding="utf-8") as f:
                bp = json.load(f)
        else:
            bp = network_discovery.generate_demo_blueprint()
        return build_interactive_dashboard_html(bp)

    @app.api_route("/twin/preview/{subpath:path}", methods=["GET", "POST"])
    async def proxy_cloned_website_preview(subpath: str, request: Request):
        target_path = "/" + subpath.lstrip("/")
        if request.url.query:
            target_path += f"?{request.url.query}"

        try:
            web_container = docker_client.containers.get("twin_web_target")
            if web_container.status != "running":
                raise HTTPException(status_code=503, detail="Web Twin container is not running.")

            runner = docker_client.containers.get(runner_name)
            runner.exec_run("iptables -F OUTPUT")

            body_bytes = await request.body() if request.method == "POST" else b""
            b64_body = base64.b64encode(body_bytes).decode("ascii")

            inner_py = (
                "import urllib.request, urllib.error, base64, json\n"
                f"url = 'http://10.250.1.20:8080{target_path}'\n"
                f"method = '{request.method}'\n"
                f"data = base64.b64decode('{b64_body}') if method == 'POST' else None\n"
                "try:\n"
                "    req = urllib.request.Request(url, data=data, method=method)\n"
                "    with urllib.request.urlopen(req, timeout=8) as r:\n"
                "        print(json.dumps({'status': r.status, 'ctype': r.headers.get('Content-Type','text/html'), 'b64': base64.b64encode(r.read()).decode()}))\n"
                "except urllib.error.HTTPError as e:\n"
                "    print(json.dumps({'status': e.code, 'ctype': 'text/html', 'b64': base64.b64encode(e.read()).decode()}))\n"
            )
            encoded_script = base64.b64encode(inner_py.encode("utf-8")).decode("ascii")

            exec_res = runner.exec_run(
                cmd=["python3", "-c", f"import base64; exec(base64.b64decode('{encoded_script}'))"]
            )
            raw_out = exec_res.output.decode("utf-8", errors="replace").strip()
            if not raw_out:
                raise RuntimeError(f"Empty response from twin container (exit={exec_res.exit_code})")

            json_line = [line for line in raw_out.splitlines() if line.strip().startswith("{")][-1]
            parsed_resp = json.loads(json_line)
            content_bytes = base64.b64decode(parsed_resp["b64"])
            ctype = parsed_resp.get("ctype", "text/html")

            if "text/html" in ctype.lower() or "text/css" in ctype.lower():
                txt = content_bytes.decode("utf-8", errors="replace")
                txt = re.sub(
                    r'(href|src|action)=["\']/(?!twin/preview/)([^"\']*)["\']',
                    r'\1="/twin/preview/\2"',
                    txt,
                )
                content_bytes = txt.encode("utf-8", errors="replace")

            return Response(content=content_bytes, status_code=parsed_resp["status"], media_type=ctype)
        except Exception as exc:
            return HTMLResponse(
                content=f"<html><body style='font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:2rem;'>"
                        f"<h3>Web Twin Preview Error</h3><pre>{exc}</pre></body></html>",
                status_code=200,
            )

    @app.get("/twin/live-state")
    def get_live_state():
        active_containers = [
            c.name for c in docker_client.containers.list()
            if c.name.startswith("nettwin_") or c.name in (runner_name, "twin_web_target")
        ]
        evidence_files = sorted(
            glob.glob(os.path.join(evidence_dir, "ev-*.json")),
            key=os.path.getmtime,
            reverse=True,
        )
        recent = []
        for fpath in evidence_files[:15]:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    rec = json.load(f)
                recent.append({
                    "evidence_id": rec.get("evidence_id"),
                    "task_id": rec.get("task_id"),
                    "agent_role": rec.get("agent_role"),
                    "command": rec.get("command"),
                    "exit_code": rec.get("exit_code"),
                    "timestamp": rec.get("timestamp"),
                })
            except Exception:
                pass

        return {
            "active_containers": len(active_containers),
            "container_names": active_containers,
            "total_executions": len(evidence_files),
            "web_twin_meta": get_web_snapshot_meta(),
            "recent_executions": recent,
        }

    @app.post("/twin/web-crawl")
    def api_web_crawl(req: WebCrawlRequest):
        snap = capture_blackbox_web_snapshot(req.target_url, max_pages=req.max_pages)
        if req.deploy_immediately and os.path.exists(bp_path):
            with open(bp_path, "r", encoding="utf-8") as f:
                bp = json.load(f)
            cleanup_stale_twin_resources(docker_client, compose_base_cmd, compose_path)
            with open(compose_path, "w", encoding="utf-8") as f:
                f.write(build_docker_compose_yaml(bp, include_network_nodes=False, include_agent_runner=True, include_web_twin=True))
            subprocess.run([*compose_base_cmd, "-f", compose_path, "up", "-d", "--remove-orphans"], capture_output=True, text=True)

        return {
            "status": "CAPTURED",
            "twin_mode": "blackbox_url",
            "original_url": snap["base_url"],
            "total_routes_captured": snap["total_routes"],
            "routes": list(snap["routes"].keys()),
            "forms_discovered": len(snap["forms"]),
            "internal_twin_endpoint": "http://10.250.1.20:8080",
            "patch_mode_constraint": "guidance-only",
        }

    @app.post("/twin/spin-up")
    def api_spin_up(req: SpinUpRequest):
        if req.scan_now or not os.path.exists(bp_path):
            bp = network_discovery.discover_live_network(target_cidr=req.subnet)
            with open(bp_path, "w", encoding="utf-8") as f:
                json.dump(bp, f, indent=2)
        else:
            with open(bp_path, "r", encoding="utf-8") as f:
                bp = json.load(f)

        is_web_mode = (req.mode == "web") or bool(req.web_url)
        if is_web_mode:
            target_url = req.web_url or "https://ibrahim06.dev"
            capture_blackbox_web_snapshot(target_url, max_pages=req.max_web_pages)

        # Clean up any leftover containers or networks from prior runs/folders
        cleanup_stale_twin_resources(docker_client, compose_base_cmd, compose_path)

        with open(os.path.abspath("twin_service_emulator.py"), "w", encoding="utf-8") as f:
            f.write(TWIN_EMULATOR_SCRIPT)
        with open(compose_path, "w", encoding="utf-8") as f:
            f.write(
                build_docker_compose_yaml(
                    bp,
                    include_network_nodes=(not is_web_mode),
                    include_agent_runner=True,
                    include_web_twin=is_web_mode,
                )
            )

        res = subprocess.run([*compose_base_cmd, "-f", compose_path, "up", "-d", "--force-recreate", "--remove-orphans"], capture_output=True, text=True)
        if res.returncode != 0:
            raise HTTPException(status_code=500, detail=f"Docker Compose failed: {res.stderr}")

        active_nodes = []
        for c in docker_client.containers.list():
            if c.name.startswith("nettwin_") or c.name in (runner_name, "twin_web_target"):
                nets = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                twin_ip = next(iter(nets.values())).get("IPAddress", "") if nets else ""
                active_nodes.append({"container_name": c.name, "status": c.status, "twin_ip": twin_ip})

        return {
            "status": "READY",
            "workspace_id": req.workspace_id,
            "run_id": req.run_id,
            "environment_id": f"twin-{uuid.uuid4()}",
            "environment_kind": "TWIN",
            "web_twin_active": is_web_mode,
            "web_twin_meta": get_web_snapshot_meta() if is_web_mode else None,
            "patch_mode_constraint": "guidance-only" if is_web_mode else "code-patch",
            "runner_container": runner_name,
            "active_nodes": active_nodes,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/twin/execute")
    def api_execute(req: ExecuteActionRequest):
        if req.environment_kind != "TWIN":
            raise HTTPException(status_code=400, detail="Gateway only accepts environment_kind='TWIN'")

        try:
            enforce_runner_scope(req.scope)
            runner = docker_client.containers.get(runner_name)
            exec_res = runner.exec_run(cmd=["sh", "-c", req.command])
            stdout_text = exec_res.output.decode("utf-8", errors="replace")

            evidence_id = f"ev-{uuid.uuid4()}"
            evidence_file = os.path.join(evidence_dir, f"{evidence_id}.json")
            record = {
                "evidence_id": evidence_id,
                "workspace_id": req.workspace_id,
                "run_id": req.run_id,
                "task_id": req.task_id,
                "environment_id": req.environment_id,
                "environment_kind": "TWIN",
                "agent_role": req.agent_role,
                "command": req.command,
                "exit_code": exec_res.exit_code,
                "output": stdout_text,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            with open(evidence_file, "w", encoding="utf-8") as f:
                json.dump(record, f, indent=2, ensure_ascii=False)

            return {
                "status": "DONE" if exec_res.exit_code == 0 else "FAILED",
                "task_id": req.task_id,
                "environment_id": req.environment_id,
                "artifact_refs": [evidence_file],
                "exit_code": exec_res.exit_code,
                "stdout": stdout_text,
            }
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @app.post("/twin/node-control")
    def api_node_control(req: NodeControlRequest):
        try:
            container = docker_client.containers.get(req.container_name)
            if req.action == "restart":
                container.restart()
            elif req.action == "stop":
                container.stop()
            elif req.action == "start":
                container.start()
            else:
                raise HTTPException(status_code=400, detail="Unsupported action")
            container.reload()
            return {
                "environment_id": req.environment_id,
                "container_name": req.container_name,
                "status": container.status,
            }
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @app.post("/twin/teardown")
    def api_teardown():
        cleanup_stale_twin_resources(docker_client, compose_base_cmd, compose_path)
        return {"status": "TERMINATED"}

    print(f"[*] Live Interactive Dashboard URL : http://127.0.0.1:{api_port}/")
    print(f"[*] Cloned Website Preview URL     : http://127.0.0.1:{api_port}/twin/preview/")
    try:
        webbrowser.open(f"http://127.0.0.1:{api_port}/")
    except Exception:
        pass
    uvicorn.run(app, host="127.0.0.1", port=api_port)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Windows / Cross-Platform Docker & Web Digital Twin Simulator"
    )
    parser.add_argument("--blueprint", type=str, default="network_blueprint.json")
    parser.add_argument("--scan-now", action="store_true")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--subnet", type=str, default=None)
    parser.add_argument("--web-url", type=str, default=None)
    parser.add_argument("--max-web-pages", type=int, default=15)
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--teardown", action="store_true")
    parser.add_argument("--serve-ui", action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--agent-api", action="store_true")
    parser.add_argument("--api-port", type=int, default=8090)
    args = parser.parse_args()

    print("=" * 74)
    print("  WINDOWS / CROSS-PLATFORM NETWORK & WEB DIGITAL TWIN")
    print("=" * 74)

    compose_base_cmd = get_docker_compose_cmd()
    compose_path = os.path.abspath("docker-compose.twin.yml")
    bp_path = os.path.abspath(args.blueprint)

    if args.teardown:
        print(f"[*] Tearing down Docker Digital Twin environment using `{' '.join(compose_base_cmd)}`...")
        subprocess.run([*compose_base_cmd, "-f", compose_path, "down", "--remove-orphans"])
        return

    if args.agent_api:
        if args.web_url:
            capture_blackbox_web_snapshot(args.web_url, max_pages=args.max_web_pages)
        start_agent_runtime_gateway(bp_path, compose_path, compose_base_cmd, api_port=args.api_port)
        return

    if args.demo:
        blueprint = network_discovery.generate_demo_blueprint()
        with open(bp_path, "w", encoding="utf-8") as f:
            json.dump(blueprint, f, indent=2)
    elif args.scan_now or not os.path.exists(bp_path):
        blueprint = network_discovery.discover_live_network(target_cidr=args.subnet)
        with open(bp_path, "w", encoding="utf-8") as f:
            json.dump(blueprint, f, indent=2)
    else:
        with open(bp_path, "r", encoding="utf-8") as f:
            blueprint = json.load(f)

    has_web_snap = os.path.exists(os.path.join("web_twin_target", "web_snapshot.json"))
    if args.web_url:
        capture_blackbox_web_snapshot(args.web_url, max_pages=args.max_web_pages)
        has_web_snap = True

    emulator_path = os.path.abspath("twin_service_emulator.py")
    with open(emulator_path, "w", encoding="utf-8") as f:
        f.write(TWIN_EMULATOR_SCRIPT)

    compose_yaml = build_docker_compose_yaml(
        blueprint,
        include_network_nodes=(not has_web_snap),
        include_agent_runner=True,
        include_web_twin=has_web_snap,
    )
    with open(compose_path, "w", encoding="utf-8") as f:
        f.write(compose_yaml)

    dashboard_html = build_interactive_dashboard_html(blueprint)
    dashboard_path = os.path.abspath("network_twin_dashboard.html")
    with open(dashboard_path, "w", encoding="utf-8") as f:
        f.write(dashboard_html)

    if args.deploy:
        res = subprocess.run([*compose_base_cmd, "-f", compose_path, "up", "-d", "--remove-orphans"])
        if res.returncode == 0:
            print("[+] Docker Digital Twin is LIVE!")

    if args.serve_ui:
        url = f"http://127.0.0.1:{args.port}/network_twin_dashboard.html"
        try:
            webbrowser.open(url)
        except Exception:
            pass
        server = HTTPServer(("127.0.0.1", args.port), SimpleHTTPRequestHandler)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()