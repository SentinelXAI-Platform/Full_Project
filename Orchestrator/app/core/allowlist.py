from urllib.parse import urlparse
from app.core.config import settings


def extract_host(target: str) -> str:
    raw = (target or "").strip()
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    return host


def extract_host_port(target: str) -> str:
    raw = (target or "").strip()
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.port:
        return f"{host}:{parsed.port}"
    return host


def is_target_authorized(target: str) -> bool:
    if settings.ALLOW_ANY_TARGET:
        return True
    host = extract_host(target)
    host_port = extract_host_port(target)
    allowed = settings.allowed_target_list
    if host in allowed or host_port in allowed:
        return True
    if host.startswith("127.") and any(item.startswith("127.") for item in allowed):
        return True
    return False
