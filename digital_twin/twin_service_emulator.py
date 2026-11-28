"""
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
                f"HTTP/1.1 200 OK\r\n"
                f"Server: {banner}\r\n"
                f"Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
                f"{body}"
            )
            conn.sendall(resp.encode("utf-8", errors="ignore"))
        else:
            greeting = f"{banner}\r\n"
            conn.sendall(greeting.encode("utf-8", errors="ignore"))
            try:
                data = conn.recv(512)
                if data:
                    conn.sendall(f"ACK from {hostname} ({service} on port {port})\r\n".encode("utf-8"))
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
