import shutil
import logging
from typing import Any, Dict, List

from app.agents.real_scanner import perform_real_recon_scan

logger = logging.getLogger("sentinelx.nmap")

COMMON_PORTS = "21,22,23,25,53,80,110,143,443,445,1433,1521,3306,3389,5432,6379,8000,8080,8081,8443,9200,27017"


def _parse_custom_port(target: str):
    host_part = target.replace("http://", "").replace("https://", "").split("/")[0]
    if ":" in host_part:
        try:
            return int(host_part.split(":")[1])
        except Exception:
            return None
    return None


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def run_recon_scan(target: str) -> Dict[str, Any]:
    """
    Use system nmap when installed. Otherwise use the built-in TCP connect scanner.
    Fast scan mode (-F) for top 100 common ports - takes 1-2 minutes.
    No NSE vuln scripts, no spoofing, no OS-detection that requires raw sockets.
    """
    custom_port = _parse_custom_port(target)
    ports = COMMON_PORTS
    if custom_port and str(custom_port) not in ports.split(","):
        ports = f"{ports},{custom_port}"

    if nmap_available():
        try:
            import nmap
            host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
            nm = nmap.PortScanner()
            # Use fast scan (-F) for top 100 common ports
            nm.scan(hosts=host, arguments="-F -sV -T5")
            hosts = nm.all_hosts()
            if not hosts:
                parsed = perform_real_recon_scan(target)
                parsed["scanner"] = "nmap_empty_then_socket"
                return parsed

            open_ports: List[int] = []
            services: List[Dict[str, Any]] = []
            ip = hosts[0]
            for proto in nm[ip].all_protocols():
                for port, meta in nm[ip][proto].items():
                    if meta.get("state") != "open":
                        continue
                    open_ports.append(int(port))
                    product = meta.get("product") or meta.get("name") or "unknown"
                    version = meta.get("version") or ""
                    banner = f"{product} {version}".strip()
                    services.append({
                        "port": int(port),
                        "name": meta.get("name") or product,
                        "product": product,
                        "version": version or banner,
                        "extrainfo": meta.get("extrainfo") or "",
                    })
            return {
                "target": target,
                "clean_host": host,
                "ip": nm[ip].get("addresses", {}).get("ipv4", ip),
                "is_alive": True,
                "open_ports": sorted(open_ports),
                "detected_services": services,
                "web_banner": next((s["version"] for s in services if s["port"] in (80, 443, 8000, 8080, 8081, 8443)), "None"),
                "scanner": "nmap_fast",
                "nmap_hosts": hosts,
            }
        except Exception as exc:
            logger.warning("nmap scan failed (%s); falling back to TCP connect scanner", exc)

    parsed = perform_real_recon_scan(target)
    parsed["scanner"] = "socket"
    return parsed
