import socket
import urllib.request
import ssl
import logging
from typing import Dict, List, Any

logger = logging.getLogger("sentinelx.scanner")

def perform_real_recon_scan(target_host: str) -> Dict[str, Any]:
    """Performs real socket & HTTP probes against target_host (e.g. scanme.nmap.org or 127.0.0.1)."""
    # Clean target string (strip http:// or https://)
    clean_host = target_host.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]

    # Extract custom port if specified (e.g. example.com:8080)
    custom_port = None
    if ":" in target_host.replace("http://", "").replace("https://", "").split("/")[0]:
        try:
            custom_port = int(target_host.replace("http://", "").replace("https://", "").split("/")[0].split(":")[1])
        except Exception:
            pass

    scan_results = {
        "target": target_host,
        "clean_host": clean_host,
        "ip": "Unresolved",
        "is_alive": False,
        "open_ports": [],
        "web_banner": "None",
        "detected_services": []
    }

    # 1. Resolve Host IP
    try:
        ip = socket.gethostbyname(clean_host)
        scan_results["ip"] = ip
        scan_results["is_alive"] = True
    except Exception as e:
        logger.warning(f"Could not resolve host {clean_host}: {e}")
        scan_results["ip"] = "Unresolved"
        scan_results["is_alive"] = False

    # 2. Real Port Scan
    target_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 9200, 27017]
    if custom_port and custom_port not in target_ports:
        target_ports.append(custom_port)

    svc_map = {
        21: "FTP Service",
        22: "SSH Remote Shell",
        23: "Telnet Unencrypted Shell",
        25: "SMTP Mail Server",
        53: "DNS Domain Service",
        80: "HTTP Web Server",
        110: "POP3 Mail Protocol",
        143: "IMAP Mail Protocol",
        443: "HTTPS SSL/TLS Gateway",
        445: "SMB File Sharing",
        1433: "MS SQL Server",
        1521: "Oracle Database",
        3306: "MySQL Database",
        3389: "RDP Remote Desktop",
        5432: "PostgreSQL Database",
        6379: "Redis In-Memory Store",
        8000: "HTTP Alt App Server",
        8080: "HTTP Alternate Web Port",
        8443: "HTTPS Alternate TLS Port",
        9200: "Elasticsearch Service",
        27017: "MongoDB NoSQL Service"
    }

    for port in target_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.8)
        result = sock.connect_ex((clean_host, port))
        if result == 0:
            scan_results["open_ports"].append(port)
            scan_results["is_alive"] = True
            svc_name = svc_map.get(port, f"Custom TCP Service ({port})")
            
            banner = "Active Live TCP Port"
            # Try basic HTTP HEAD request banner grab for HTTP/HTTPS ports
            if port in [80, 443, 8000, 8080, 8443] or port == custom_port:
                try:
                    proto = "https" if port in [443, 8443] else "http"
                    test_url = f"{proto}://{clean_host}:{port}"
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    req = urllib.request.Request(test_url, headers={'User-Agent': 'SentinelX-Security-Scanner/2.0'}, method='HEAD')
                    with urllib.request.urlopen(req, timeout=1.5, context=ctx) as resp:
                        srv = resp.headers.get('Server') or resp.headers.get('X-Powered-By')
                        if srv:
                            banner = srv
                            if scan_results["web_banner"] == "None":
                                scan_results["web_banner"] = srv
                except Exception:
                    pass

            scan_results["detected_services"].append({
                "port": port,
                "name": svc_name,
                "version": banner
            })
        sock.close()

    # NO FAKE FALLBACKS: If no open ports, results remain accurately empty.

    return scan_results
