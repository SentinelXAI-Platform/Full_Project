"""Bounded CNAME takeover-candidate observation; never claims or exploits resources."""
from __future__ import annotations

from app.net.http import request_with_retries
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.dns_resolve import resolve_with_fallback
from app.tools.registry import tool

# GitHub Pages documentation: "There isn't a GitHub Pages site here".
# Amazon S3 REST error documentation: NoSuchBucket.
# Heroku help/error page: No such app.
# Azure App Service documentation: 404 Web Site not found.
# Netlify/Shopify documented default unavailable-site pages.
KNOWN_VULNERABLE_CNAME_FINGERPRINTS = {
    "github-pages": (".github.io", "There isn't a GitHub Pages site here"),
    "aws-s3": (".s3.amazonaws.com", "NoSuchBucket"),
    "heroku": (".herokuapp.com", "No such app"),
    "azure-app-service": (".azurewebsites.net", "404 Web Site not found"),
    "azure-cloud-service": (".cloudapp.net", "Web app not found"),
    "netlify": (".netlify.app", "Not Found"),
    "netlify-legacy": (".netlify.com", "Not Found"),
    "shopify": (".myshopify.com", "Sorry, this shop is currently unavailable"),
    "surge-sh": (".surge.sh", "project not found"),
    "fastly": (".fastly.net", "Fastly error: unknown domain"),
    "pantheon": (".pantheonsite.io", "The gates are closed"),
    "wordpress": (".wordpress.com", "Do you want to register"),
    "zendesk": (".zendesk.com", "Help Center Closed"),
    "bitbucket": (".bitbucket.io", "Repository not found"),
}

def _hosts(ctx: ToolContext) -> list[str]:
    supplied = ctx.option("subdomains", {})
    if isinstance(supplied, dict): return sorted(str(x) for x in supplied)
    if isinstance(supplied, list): return sorted(str(x) for x in supplied)
    return []

def _cname_chain(host: str) -> list[str]:
    chain: list[str] = []
    current = host
    for _ in range(5):
        values = [value.rstrip(".") for value in resolve_with_fallback(current, "CNAME").answers]
        if not values or values[0] in chain:
            break
        current = values[0]
        chain.append(current)
    return chain

@tool(name="subdomain_takeover", description="Check discovered CNAMEs for documented unclaimed-provider responses.", category="DNS", effect_class=EffectClass.READ_ONLY, capability="subdomain_takeover", requires=("hostname",), profiles=("web", "network", "full"), order=90)
def subdomain_takeover(ctx: ToolContext) -> ToolResult:
    """Does not enumerate hosts, claim resources, or exploit takeover candidates."""
    candidates = []
    for host in _hosts(ctx):
        cnames = _cname_chain(host)
        for cname in cnames:
            match = next(((service, signature) for service, (suffix, signature) in KNOWN_VULNERABLE_CNAME_FINGERPRINTS.items() if cname.lower().endswith(suffix)), None)
            if not match: continue
            service, signature = match
            response = request_with_retries("https://" + host, method="GET", retries=0, follow_redirects=False)
            if response.status_code is None:
                response = request_with_retries("http://" + host, method="GET", retries=0, follow_redirects=False)
            if response.status_code is None:
                classification = "cname_dangling_unconfirmed"
            elif signature and signature.lower() in response.text.lower():
                classification = "vulnerable_takeover_candidate"
            else:
                continue
            candidates.append({"host": host, "cname": cname, "provider": service, "classification": classification, "http_status": response.status_code, "detail": "CNAME matches provider pattern; provider response was not treated as exploitation."})
    return ToolResult(tool="subdomain_takeover", status="ok" if candidates else "partial", summary=f"{len(candidates)} CNAME takeover candidate observation(s) from {len(_hosts(ctx))} discovered subdomain(s).", data={"candidates": candidates, "tested": len(_hosts(ctx))}, evidence=[evidence("subdomain_takeover", f"{x['host']} -> {x['cname']}: {x['classification']}") for x in candidates], command="CNAME resolve + one unauthenticated GET per provider-matched host", note="Candidate signals only; no takeover was attempted or asserted.")
