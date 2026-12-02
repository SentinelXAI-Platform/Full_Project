"""WHOIS registration lookup.

Queries registration data for an authorized domain over TCP/43, following a
single referral. Read-only OSINT; used to record registrar, creation/expiry
dates and name servers.
"""

from __future__ import annotations

import socket

from app.tools.base import EffectClass, ToolContext, ToolResult, evidence, run_command, which
from app.tools.registry import tool

_IANA = "whois.iana.org"

_FIELDS = {
    "registrar",
    "registrant organization",
    "org",
    "creation date",
    "created",
    "registry expiry date",
    "expiry date",
    "expiration date",
    "updated date",
    "name server",
    "nserver",
    "domain status",
    "status",
}


def _whois_query(server: str, query: str, timeout: float = 8.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _parse(text: str) -> dict:
    result: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" not in line or line.startswith("%") or line.startswith("#"):
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key in _FIELDS and value.strip():
            result.setdefault(key, []).append(value.strip())
    return result


@tool(
    name="whois_lookup",
    description="Registration (WHOIS) lookup for a domain.",
    category="OSINT",
    effect_class=EffectClass.READ_ONLY,
    capability="whois",
    requires=("hostname",),
    profiles=("web", "network", "full"),
    order=70,
)
def whois_lookup(ctx: ToolContext) -> ToolResult:
    domain = ctx.target.host
    try:
        referral_text = _whois_query(_IANA, domain)
        refer = None
        for line in referral_text.splitlines():
            if line.lower().startswith("refer:"):
                refer = line.split(":", 1)[1].strip()
                break
        body = _whois_query(refer, domain) if refer else referral_text
    except OSError:
        binary = which("whois")
        body = ""
        if binary is not None:
            try:
                proc = run_command([binary, domain], timeout=12)
                if proc.returncode == 0:
                    body = proc.stdout
            except Exception:
                body = ""

    parsed = _parse(body)
    if not parsed:
        # RDAP HTTPS fallback (from GR_Projectt whois_lookup approach when TCP/43 WHOIS fails or is empty)
        try:
            from app.net.http import request_with_retries
            import json as _json
            from urllib.parse import quote
            rdap = request_with_retries(f"https://rdap.org/domain/{quote(domain)}", method="GET", retries=0, follow_redirects=True)
            if rdap.ok:
                rdata = _json.loads(rdap.text)
                if isinstance(rdata, dict):
                    if rdata.get("status"):
                        parsed["domain status"] = [str(s) for s in rdata.get("status", [])]
                    for ev in rdata.get("events", []) or []:
                        act, dt = ev.get("eventAction"), ev.get("eventDate")
                        if act and dt:
                            parsed[f"{act} date"] = [str(dt)]
                    for ns in rdata.get("nameservers", []) or []:
                        if ns.get("ldhName"):
                            parsed.setdefault("name server", []).append(str(ns["ldhName"]))
                    for ent in rdata.get("entities", []) or []:
                        roles = ent.get("roles") or []
                        if "registrar" in roles:
                            vcard = ent.get("vcardArray") or []
                            fn = next((item[3] for item in (vcard[1] if len(vcard) > 1 else []) if isinstance(item, list) and item[0] == "fn" and len(item) > 3), None)
                            if fn or ent.get("handle"):
                                parsed.setdefault("registrar", []).append(str(fn or ent.get("handle")))
        except Exception:
            pass
    if not parsed:
        return ToolResult(
            tool="whois_lookup",
            status="partial",
            summary="WHOIS returned no parseable registration fields.",
            data={"fields": {}},
            command=f"whois {domain}",
        )
    return ToolResult(
        tool="whois_lookup",
        status="ok",
        summary=f"WHOIS returned {len(parsed)} field group(s).",
        data={"fields": parsed},
        evidence=[evidence("whois_lookup", f"{k}: {v}") for k, v in list(parsed.items())[:6]],
        command=f"whois {domain}",
    )
