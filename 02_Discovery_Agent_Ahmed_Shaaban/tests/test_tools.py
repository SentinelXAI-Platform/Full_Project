import app.tools  # noqa: F401
from app.safety.authorization import normalize_target
from app.tools.base import ToolContext
from app.tools.registry import get


def _ctx(target, **options):
    return ToolContext(target=normalize_target(target), scan_id="test", options=options)


def test_tcp_scan_finds_open_local_port(open_tcp_port):
    ctx = _ctx("127.0.0.1", tcp_ports=[open_tcp_port], tcp_concurrency=10)
    result = get("tcp_scan").function(ctx)
    assert result.status == "ok"
    ports = {p["port"] for p in result.data["ports"]}
    assert open_tcp_port in ports


def test_tcp_scan_reports_no_open_port_when_closed():
    # 1 is a reserved port; connection should be refused quickly.
    ctx = _ctx("127.0.0.1", tcp_ports=[1], tcp_timeout=1)
    result = get("tcp_scan").function(ctx)
    assert result.status == "ok"
    assert result.data["ports"] == []


def test_tls_unavailable_on_plain_http(local_http_server):
    base_url, _host, _port = local_http_server
    result = get("tls_posture").function(_ctx(base_url))
    assert result.status == "unavailable"


def test_http_posture_collects_headers_and_cookies(local_http_server):
    base_url, _host, _port = local_http_server
    result = get("http_posture").function(_ctx(base_url))
    assert result.status == "ok"
    data = result.data
    assert data["http_status"] == 200
    assert "content-security-policy" in data["missing_headers"]
    assert any(c["name"] == "session" and not c["secure"] for c in data["cookies"])
    assert "TRACE" in (data["methods"] or "")


def test_web_content_retrieves_robots(local_http_server):
    base_url, _host, _port = local_http_server
    result = get("web_content").function(_ctx(base_url))
    assert result.status == "ok"
    robots = result.data["found"].get("/robots.txt")
    assert robots is not None
    assert "/admin" in robots["disallow"]


def test_nmap_reports_unavailable_without_binary():
    result = get("nmap_discovery").function(_ctx("127.0.0.1"))
    assert result.status == "unavailable"


def test_service_banner_reads_local_banner(banner_server):
    ctx = _ctx("127.0.0.1", services=[{"port": banner_server}])
    result = get("service_banner").function(ctx)
    assert result.status == "ok"
    assert "OpenSSH" in result.data["banners"][str(banner_server)]


def test_http_curl_alternative_returns_status(local_http_server):
    base_url, _host, _port = local_http_server
    result = get("http_curl").function(_ctx(base_url))
    assert result.status == "ok"
    assert "200" in result.data["status_line"]


def test_ssh_algorithms_reads_banner(banner_server):
    ctx = _ctx("127.0.0.1", services=[{"port": banner_server, "service": "ssh"}])
    result = get("ssh_algorithms").function(ctx)
    assert result.status in {"ok", "partial"}
    assert "OpenSSH" in result.data.get("banner", "")


def test_advisory_match_flags_known_vulnerable_version():
    ctx = _ctx(
        "127.0.0.1",
        services=[{"port": 80, "service": "http", "product": "Apache httpd", "version": "2.4.49"}],
    )
    result = get("advisory_match").function(ctx)
    assert result.status == "ok"
    assert "CVE-2021-41773" in {match["cve"] for match in result.data["matches"]}


def test_advisory_match_no_match_for_patched_version():
    ctx = _ctx(
        "127.0.0.1",
        services=[{"port": 80, "product": "Apache httpd", "version": "2.4.60"}],
    )
    result = get("advisory_match").function(ctx)
    assert result.data["matches"] == []


def test_tls_name_dict_handles_flat_and_nested_layouts():
    from app.tools.tls_tool import _name_dict

    flat = (("commonName", "example.com"), ("countryName", "US"))
    nested = ((("commonName", "example.com"),), (("countryName", "US"),))
    expected = {"commonName": "example.com", "countryName": "US"}
    assert _name_dict(flat) == expected
    assert _name_dict(nested) == expected
    assert _name_dict(()) == {}


def test_http_banner_parser_uses_server_header_not_status_protocol():
    from app.tools.banner_tool import parse_banner
    assert parse_banner("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n") == ("nginx", "1.18.0")


def test_http_banner_without_server_header_is_not_a_product():
    from app.tools.banner_tool import parse_banner
    assert parse_banner("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n") == (None, None)


def test_cors_check_classifies_reflection_with_credentials(monkeypatch):
    from app.net.http import HttpResult
    import app.tools.cors_check_tool as cors

    monkeypatch.setattr(cors, "request_with_retries", lambda *a, **k: HttpResult(url=a[0], status_code=200, headers={"access-control-allow-origin": cors.PROBE_ORIGIN, "access-control-allow-credentials": "true"}))
    result = get("cors_check").function(_ctx("https://example.test"))
    assert result.data["classification"] == "reflects_arbitrary_origin_with_credentials"


def test_js_extraction_keeps_routes_unrequested(monkeypatch):
    from app.net.http import HttpResult
    import app.tools.js_endpoint_tool as js

    monkeypatch.setattr(js, "request_with_retries", lambda url, **k: HttpResult(url=url, status_code=200, body=b'fetch("/api/users"); const q = "/graphql";'))
    result = get("js_endpoint_extraction").function(_ctx("https://example.test", prior_results={"http_posture": {"data": {"scripts": ["/app.js", "https://cdn.example/lib.js"]}}}))
    assert result.data["paths"] == ["/api/users", "/graphql"]
    assert result.data["graphql_detected"] is True


def test_email_auth_does_not_probe_dkim_without_selector(monkeypatch):
    import app.tools.email_auth_tool as email
    queries = []
    def resolve(host, rtype):
        queries.append((host, rtype))
        values = {("example.test", "TXT"): ["v=spf1 -all"], ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject"], ("example.test", "MX"): ["10 mx.example.test."], ("mx.example.test", "A"): ["192.0.2.1"]}.get((host, rtype), [])
        return email.DnsQuery("present" if values else "absent", values)
    monkeypatch.setattr(email, "_query", resolve)
    result = get("email_auth").function(_ctx("example.test"))
    assert result.data["dkim_status"] == "unassessed"
    assert not any("_domainkey" in host for host, _ in queries)


def test_email_auth_dns_failure_is_partial_and_unresolved(monkeypatch):
    import app.tools.email_auth_tool as email
    monkeypatch.setattr(email, "_query", lambda *args: email.DnsQuery("unresolved", []))
    result = get("email_auth").function(_ctx("example.test"))
    assert result.status == "partial"
    assert result.data["spf_present"] is None
    assert result.data["dmarc_present"] is None
    assert result.data["mx_present"] is None
    assert "DNS resolution failed" in result.summary


def test_email_auth_confirmed_absence_remains_false(monkeypatch):
    import app.tools.email_auth_tool as email
    monkeypatch.setattr(email, "_query", lambda *args: email.DnsQuery("absent", []))
    result = get("email_auth").function(_ctx("example.test"))
    assert result.status == "ok"
    assert result.data["spf_present"] is False
    assert result.data["dmarc_present"] is False
    assert result.data["mx_present"] is False


def test_takeover_marks_unreachable_provider_cname_unconfirmed(monkeypatch):
    from app.net.http import HttpResult
    import app.tools.subdomain_takeover_tool as takeover
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(takeover, "resolve_with_fallback", lambda host, rtype: ResolveResult(["missing.github.io."], "present", "default", "default"))
    monkeypatch.setattr(takeover, "request_with_retries", lambda *a, **k: HttpResult(url=a[0], error="timeout"))
    result = get("subdomain_takeover").function(_ctx("example.test", subdomains={"old.example.test": []}))
    assert result.data["candidates"][0]["classification"] == "cname_dangling_unconfirmed"


def test_dns_fallback_uses_google_after_default_failure(monkeypatch):
    import app.tools.dns_resolve as dns
    calls = []
    def resolve_once(name, rtype, *, resolver, timeout):
        calls.append(resolver)
        if resolver is None:
            return dns.ResolveResult([], "unresolved", "default", "default")
        return dns.ResolveResult(["v=spf1 -all"], "present", resolver, f"fallback:{resolver}")
    monkeypatch.setattr(dns, "_resolve_once", resolve_once)
    result = dns.resolve_with_fallback("example.test", "TXT")
    assert result.answers == ["v=spf1 -all"]
    assert result.resolver_used == "8.8.8.8"
    assert result.basis == "fallback:8.8.8.8"
    assert calls == [None, "8.8.8.8"]


def test_dns_recon_command_discloses_fallback_resolver(monkeypatch):
    import app.tools.dns_tool as dns_tool
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(dns_tool, "resolve_with_fallback", lambda host, rtype: ResolveResult(["192.0.2.1"] if rtype == "A" else [], "present" if rtype == "A" else "absent", "8.8.8.8", "fallback:8.8.8.8"))
    result = get("dns_recon").function(_ctx("example.test"))
    assert result.data["records"]["A"] == ["192.0.2.1"]
    assert "resolver=8.8.8.8 fallback" in result.command


def test_dns_default_success_does_not_query_public_resolvers(monkeypatch):
    import app.tools.dns_resolve as dns
    calls = []
    monkeypatch.setattr(dns, "_resolve_once", lambda name, rtype, *, resolver, timeout: (calls.append(resolver) or dns.ResolveResult(["192.0.2.1"], "present", "default", "default")))
    assert dns.resolve_with_fallback("example.test", "A").resolver_used == "default"
    assert calls == [None]


def test_dns_every_resolver_failure_remains_unresolved(monkeypatch):
    import app.tools.dns_resolve as dns
    monkeypatch.setattr(dns, "_resolve_once", lambda name, rtype, *, resolver, timeout: dns.ResolveResult([], "unresolved", resolver or "default", "default" if resolver is None else f"fallback:{resolver}"))
    result = dns.resolve_with_fallback("example.test", "TXT")
    assert result.outcome == "unresolved"
    assert result.answers == []


def test_origin_discovery_filters_cloudflare_and_marks_candidate(monkeypatch):
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(origin, "_ct_subdomains", lambda domain: ["edge.example.test", "origin.example.test"])
    answers = {"example.test": ["104.16.1.1"], "edge.example.test": ["104.16.2.2"], "origin.example.test": ["192.0.2.40"]}
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(answers[name], "present", "default", "default"))
    monkeypatch.setattr(origin, "_verify", lambda ip, host, front: "likely_origin")
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda name, cached: {"title": "Subdomain"})
    monkeypatch.setattr(origin, "_enrich_likely_origin", lambda ip: [])
    result = get("origin_discovery_scan").function(_ctx("https://example.test", prior_results={"http_posture": {"data": {"title": "Site"}}}))
    assert result.data["front_end_cdn"] == ["cloudflare"]
    assert result.data["origin_candidates"] == [{"subdomain": "origin.example.test", "ip": "192.0.2.40", "verification": "likely_origin", "reference_subdomain": "origin.example.test", "banner_services": []}]


def test_origin_discovery_cdn_range_classification():
    from app.tools.origin_discovery_tool import _cdn_for
    assert _cdn_for("104.16.1.1") == "cloudflare"
    assert _cdn_for("192.0.2.10") is None


def test_ct_lookup_reports_http_status_and_body_snippet(monkeypatch):
    from io import BytesIO
    from urllib.error import HTTPError
    import app.tools.origin_discovery_tool as origin
    def fail(*args, **kwargs):
        return (_ for _ in ()).throw(HTTPError("https://crt.sh", 429, "Too Many Requests", {}, BytesIO(b"Rate limited; retry later")))
    monkeypatch.setattr(origin, "urlopen", fail)
    monkeypatch.setattr(origin.time, "sleep", lambda seconds: None)
    result = get("origin_discovery_scan").function(_ctx("example.test"))
    assert result.status == "unavailable"
    assert "HTTP 429" in result.summary
    assert "Rate limited" in result.error


def test_ct_lookup_retries_once_then_succeeds_with_browser_user_agent(monkeypatch):
    from io import BytesIO
    from urllib.error import HTTPError
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult
    calls = []
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return None
        def read(self): return b'[{"name_value":"origin.example.test"}]'
    def open_mock(request, timeout):
        calls.append(request)
        if len(calls) == 1:
            raise HTTPError("https://crt.sh", 403, "Forbidden", {}, BytesIO(b"blocked"))
        return Response()
    monkeypatch.setattr(origin, "urlopen", open_mock)
    monkeypatch.setattr(origin.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(["192.0.2.40"], "present", "default", "default"))
    monkeypatch.setattr(origin, "_verify", lambda *args: "uncertain")
    result = get("origin_discovery_scan").function(_ctx("example.test"))
    assert result.status == "ok"
    assert len(calls) == 2
    assert calls[0].get_header("User-agent") == origin.CT_BROWSER_USER_AGENT


def test_origin_candidate_inventory_wiring_validates_contract():
    from datetime import datetime, timezone
    from app.agents.inventory import build_inventory
    from app.contracts import default_discovery_input
    state = {"host": "example.test", "base_url": "https://example.test", "executed": ["origin_discovery_scan"], "results": {"origin_discovery_scan": {"status": "ok", "command": "CT", "evidence": [], "data": {"origin_candidates": [{"subdomain": "origin.example.test", "ip": "192.0.2.40", "verification": "uncertain"}]}}}, "services": [], "coverage_gaps": []}
    inventory = build_inventory(state, default_discovery_input("https://example.test", consent=True), datetime.now(timezone.utc))
    assert any(asset.asset_id == "asset:origin:192.0.2.40" for asset in inventory.assets)
    assert any(link.relation == "candidate-origin" for link in inventory.relationship_proposals)


def test_origin_verification_uses_candidate_subdomain_reference(monkeypatch):
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(origin, "_ct_subdomains", lambda domain: ["learn.example.test"])
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(["192.0.2.40"], "present", "default", "default"))
    references = {"learn.example.test": {"title": "Learning Portal"}}
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda name, cached: references.get(name))
    seen = []
    def verify(ip, host, reference):
        seen.append((host, reference["title"]))
        return "likely_origin" if reference["title"] == "Learning Portal" else "not_origin"
    monkeypatch.setattr(origin, "_verify", verify)
    monkeypatch.setattr(origin, "_enrich_likely_origin", lambda ip: [])
    result = get("origin_discovery_scan").function(_ctx("https://example.test", prior_results={"http_posture": {"data": {"title": "Cloudflare Challenge"}}}))
    assert seen == [("learn.example.test", "Learning Portal")]
    assert result.data["origin_candidates"][0]["verification"] == "likely_origin"


def test_origin_verification_without_subdomain_reference_is_uncertain(monkeypatch):
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(origin, "_ct_subdomains", lambda domain: ["learn.example.test"])
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(["192.0.2.40"], "present", "default", "default"))
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda *args: None)
    result = get("origin_discovery_scan").function(_ctx("https://example.test"))
    candidate = result.data["origin_candidates"][0]
    assert candidate["verification"] == "uncertain"
    assert "no reference response available for learn.example.test" in candidate["verification_reason"]


def test_likely_origin_banner_enrichment_creates_service_records(monkeypatch):
    from datetime import datetime, timezone
    import app.tools.origin_discovery_tool as origin
    from app.agents.inventory import build_inventory
    from app.contracts import default_discovery_input
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(origin, "_ct_subdomains", lambda domain: ["origin.example.test"])
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(["192.0.2.40"], "present", "default", "default"))
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda *args: {"title": "Origin"})
    monkeypatch.setattr(origin, "_verify", lambda *args: "likely_origin")
    calls = []
    def grab(ip, port, timeout):
        calls.append(port)
        return {80: "Server: nginx/1.25.3", 22: "SSH-2.0-OpenSSH_8.9p1"}.get(port)
    monkeypatch.setattr(origin, "_grab", grab)
    result = get("origin_discovery_scan").function(_ctx("https://example.test"))
    assert calls == [80, 443, 22]
    candidate = result.data["origin_candidates"][0]
    state = {"host": "example.test", "base_url": "https://example.test", "executed": ["origin_discovery_scan"], "results": {"origin_discovery_scan": result.to_dict()}, "services": [], "coverage_gaps": []}
    inventory = build_inventory(state, default_discovery_input("https://example.test", consent=True), datetime.now(timezone.utc))
    records = {service.port: service for service in inventory.services}
    assert set(records) == {80, 22}
    assert (records[80].product, records[80].version) == ("nginx", "1.25.3")
    assert (records[22].product, records[22].version) == ("OpenSSH", "8.9p1")
    assert records[80].asset_id == "asset:origin:192.0.2.40"
    assert records[80].version_basis.value == "banner"
    assert "unconfirmed origin candidate" in records[80].uncertainty[0]
    assert candidate["banner_services"]


def test_non_likely_origin_does_not_attempt_banner_enrichment(monkeypatch):
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult
    monkeypatch.setattr(origin, "_ct_subdomains", lambda domain: ["origin.example.test"])
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, rtype: ResolveResult(["192.0.2.40"], "present", "default", "default"))
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda *args: {"title": "Origin"})
    monkeypatch.setattr(origin, "_verify", lambda *args: "uncertain")
    monkeypatch.setattr(origin, "_enrich_likely_origin", lambda ip: (_ for _ in ()).throw(AssertionError("must not enrich uncertain candidate")))
    result = get("origin_discovery_scan").function(_ctx("https://example.test"))
    assert "banner_services" not in result.data["origin_candidates"][0]


def test_unparsed_origin_banner_retains_reachable_service_without_product(monkeypatch):
    from datetime import datetime, timezone
    from app.agents.inventory import build_inventory
    from app.contracts import default_discovery_input
    state = {"host": "example.test", "executed": ["origin_discovery_scan"], "results": {"origin_discovery_scan": {"status": "ok", "command": "banner", "evidence": [], "data": {"origin_candidates": [{"ip": "192.0.2.40", "subdomain": "origin.example.test", "verification": "likely_origin", "banner_services": [{"port": 80, "banner": "unrecognised greeting", "product": None, "version": None}]}]}}}, "services": [], "coverage_gaps": []}
    inventory = build_inventory(state, default_discovery_input("https://example.test", consent=True), datetime.now(timezone.utc))
    assert len(inventory.services) == 1
    assert inventory.services[0].product is None
    assert inventory.services[0].version is None


def test_passive_dnsdumpster_and_spf_feed_origin_discovery(monkeypatch):
    import app.tools.domain_discovery_tool as dom
    import app.tools.origin_discovery_tool as origin
    from app.tools.dns_resolve import ResolveResult

    class _FakeResp:
        def __init__(self, text: str, ok: bool = True):
            self.text = text
            self.ok = ok

    def fake_json(url: str, *, headers=None):
        if "api.dnsdumpster.com" in url:
            assert headers == {"X-API-Key": "dd-test-key"}
            return {
                "a": [
                    {"host": "example.test", "ips": [{"ip": "104.16.1.1", "asn": "13335", "asn_name": "Cloudflare"}]},
                    {"host": "direct.example.test", "ips": [{"ip": "198.51.100.44", "asn": "24940", "asn_name": "Hetzner"}]},
                ],
                "mx": [{"host": "mail.example.test", "ips": [{"ip": "198.51.100.55", "asn": "24940", "asn_name": "Hetzner"}]}],
            }
        return []

    def fake_req(url: str, **_kwargs):
        if "hackertarget" in url:
            return _FakeResp("edge.example.test,104.16.2.2\n")
        if "rapiddns" in url:
            return _FakeResp("<table><tr><td>legacy.example.test</td><td>203.0.113.77</td></tr></table>")
        return _FakeResp("", ok=False)

    monkeypatch.setattr(dom, "_json", fake_json)
    monkeypatch.setattr(dom, "request_with_retries", fake_req)
    monkeypatch.setattr(origin, "_ct_subdomains", lambda _domain: [])
    monkeypatch.setattr(origin, "resolve_with_fallback", lambda name, _rtype: ResolveResult(["104.16.1.1"] if name == "example.test" else [], "present", "default", "default"))
    monkeypatch.setattr(origin, "_reference_for_subdomain", lambda *_args: None)

    passive_res = get("passive_subdomains").function(_ctx("https://example.test", dnsdumpster_api_key="dd-test-key"))
    assert passive_res.data["sources"]["dnsdumpster"] == "ok"
    assert passive_res.data["sources"]["rapiddns"] == "ok"
    assert any(rec["ip"] == "198.51.100.44" and rec["source"] == "dnsdumpster" for rec in passive_res.data["host_ip_records"])

    origin_res = get("origin_discovery_scan").function(
        _ctx(
            "https://example.test",
            prior_results={
                "passive_subdomains": passive_res.to_dict(),
                "email_auth": {"data": {"spf": ["v=spf1 ip4:203.0.113.88 ~all"], "mx": []}},
            },
        )
    )
    by_ip = {c["ip"]: c for c in origin_res.data["origin_candidates"]}
    assert "104.16.1.1" not in by_ip
    assert by_ip["198.51.100.44"]["source"] == "dnsdumpster"
    assert by_ip["198.51.100.44"]["provider"] == "Hetzner"
    assert by_ip["203.0.113.77"]["source"] == "rapiddns"
    assert by_ip["203.0.113.88"]["source"] == "email_spf"


def test_web_content_follows_recursive_sitemap_index_and_robots(monkeypatch):
    from app.net.http import HttpResult
    import app.tools.paths_tool as pt

    pages = {
        "https://example.test/robots.txt": (200, "User-agent: *\nDisallow: /admin-secret\nSitemap: https://example.test/sitemap_index.xml\n"),
        "https://example.test/sitemap_index.xml": (200, "<sitemapindex><sitemap><loc>https://example.test/sm-a.xml</loc></sitemap></sitemapindex>"),
        "https://example.test/sm-a.xml": (200, "<urlset>" + "".join(f"<url><loc>https://example.test/p{i}</loc></url>" for i in range(95)) + "</urlset>"),
    }

    def fake_req(url: str, **_kwargs):
        if url in pages:
            st, txt = pages[url]
            return HttpResult(url=url, final_url=url, status_code=st, body=txt.encode("utf-8"))
        return HttpResult(url=url, final_url=url, status_code=404, body=b"")

    monkeypatch.setattr(pt, "request_with_retries", fake_req)
    res = get("web_content").function(_ctx("https://example.test"))
    assert len(res.data["sitemap_urls"]) == 95
    assert any(f.get("url") == "https://example.test/sm-a.xml" for f in res.data["sitemap_files"])
    assert "recursive sitemap follow" in (res.command or "")


def test_historical_urls_merges_cdx_otx_urlscan(monkeypatch):
    import app.tools.domain_discovery_tool as dom

    def fake_json(url: str, *, headers=None):
        if "web.archive.org" in url and ".xml" not in url:
            return [["original", "timestamp", "statuscode"], ["https://example.test/old-api?id=1", "20240101", "200"]]
        if "web.archive.org" in url and ".xml" in url:
            return [["original"], ["https://example.test/old-sitemap.xml"]]
        if "otx.alienvault.com" in url:
            return {"url_list": [{"url": "https://api.example.test/v1/users?page=2"}]}
        if "urlscan.io" in url:
            return {"results": [{"page": {"url": "https://example.test/login"}}]}
        return []

    monkeypatch.setattr(dom, "_json", fake_json)
    res = get("historical_urls").function(_ctx("https://example.test"))
    found_urls = {u["url"] for u in res.data["urls"]}
    assert "https://example.test/old-api?id=" in found_urls
    assert "https://api.example.test/v1/users?page=" in found_urls
    assert "https://example.test/login" in found_urls
    assert "https://example.test/old-sitemap.xml" in res.data["archived_sitemaps"]
    assert "web.archive.org/cdx" in (res.command or "")


def test_collect_node_streams_start_done_command_and_duration(local_http_server):
    from app.agents.nodes import collect_node

    base_url, _host, _port = local_http_server
    events = []
    tool_updates = []
    state = {
        "target": base_url,
        "base_url": base_url,
        "profile": "web",
        "scan_id": "test-stream",
        "tool_plan": ["web_content"],
        "executed": [],
        "results": {},
        "services": [],
        "progress_callback": events.append,
        "tool_result_callback": lambda name, payload: tool_updates.append((name, payload)),
    }
    collect_node(state)
    assert any(e.startswith("[TOOL_START] web_content") for e in events)
    assert any(e.startswith("[TOOL_DONE] web_content") and "cmd=" in e for e in events)
    assert len(tool_updates) == 1
    assert tool_updates[0][0] == "web_content"
    assert isinstance(tool_updates[0][1].get("duration_ms"), int)
    assert tool_updates[0][1].get("command")

