"""Bounded public remediation research; no target network or arbitrary URL access.

Domain providers are replaceable. Records are candidate evidence, never authority
to apply a change or proof that a product/version is affected.
"""
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
import re
import httpx
from .contracts import PatchInput, ResearchBundle, ResearchSource
from .integrity import digest

NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
OSV = 'https://api.osv.dev/v1/query'
GUIDES = {
    'TLS': ('https://docs.tlsref.org/server-side-tls.html', 'TLSRef server configuration guidance'),
    'SSH': ('https://man.openbsd.org/sshd_config', 'OpenSSH sshd_config manual'),
    'FIREWALL': ('https://wiki.nftables.org/wiki-nftables/index.php/Simple_ruleset_for_a_server',
                 'nftables server ruleset guidance'),
}
GUIDE_FOCUS = {
    'TLS': ('Intermediate compatibility (recommended)', 'Protocols:'),
    'SSH': ('PasswordAuthentication Specifies whether password authentication is allowed',
            'PasswordAuthentication', 'AuthenticationMethods'),
    'FIREWALL': ('ip saddr', 'allow'),
}
VENDOR_HOSTS = frozenset({
    'openssh.org', 'openssh.com', 'openbsd.org', 'nginx.org', 'apache.org',
    'cisco.com', 'fortinet.com', 'ubuntu.com', 'redhat.com', 'debian.org',
    'microsoft.com', 'paloaltonetworks.com',
})


class _VisibleText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style', 'noscript'):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'noscript') and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def _clean(value, limit=2000):
    return re.sub(r'\s+', ' ', str(value)).strip()[:limit]


def _vendor_url(url):
    """Only a small public vendor list; never follow redirects or fetch model URLs."""
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').lower()
        return (parsed.scheme == 'https' and parsed.port in (None, 443)
                and not parsed.username and not parsed.password and len(url) <= 1200
                and any(host == root or host.endswith('.'+root) for root in VENDOR_HOSTS))
    except ValueError:
        return False


class NetworkResearcher:
    """Search NVD by exact CVE or public product terms, OSV by exact package, then read official guides.

    The caller supplies trusted, public search identifiers. Raw findings, IPs,
    hostnames, credentials and snapshots are never sent to external sources.
    """
    def __init__(self, client=None, *, max_bytes=400_000):
        self.client = client or httpx.Client(timeout=httpx.Timeout(8, connect=3),
            trust_env=False, follow_redirects=False,
            headers={'User-Agent': 'SentinelX-Patch-Research/1.1', 'Accept': 'application/json, text/html'})
        self.owns_client = client is None
        self.max_bytes = max_bytes

    def close(self):
        if self.owns_client:
            self.client.close()

    def _read(self, method, url, *, params=None, json=None, expected='json', vendor_redirects=0):
        with self.client.stream(method, url, params=params, json=json) as response:
            if response.status_code in (301, 302, 303, 307, 308) and vendor_redirects:
                destination = urljoin(str(response.url), response.headers.get('location', ''))
                if not _vendor_url(destination):
                    raise ValueError('vendor redirect left allowlist')
                return self._read('GET', destination, expected=expected, vendor_redirects=vendor_redirects-1)
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError('research source returned no content')
            media_type = response.headers.get('content-type', '').split(';', 1)[0].lower()
            accepted = ('application/json', 'text/plain') if expected == 'json' else ('text/html', 'text/plain')
            if media_type and media_type not in accepted:
                raise ValueError('unsupported research content type')
            size = 0
            chunks = []
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > self.max_bytes:
                    raise ValueError('research response exceeded byte limit')
                chunks.append(chunk)
            return b''.join(chunks).decode('utf-8', errors='replace')

    def _source(self, *, provider, url, title, excerpt, relevance, retrieved_at,
                cve_id=None, published_at=None, modified_at=None, advisory_urls=()):
        excerpt = _clean(excerpt, 2400)
        if not excerpt:
            return None
        return ResearchSource(source_id=digest({'provider': provider, 'url': url,
            'excerpt': excerpt, 'modified_at': modified_at}), provider=provider, url=url,
            title=_clean(title, 240), excerpt=excerpt, relevance=relevance,
            cve_id=cve_id, published_at=published_at, modified_at=modified_at,
            advisory_urls=tuple(advisory_urls)[:5], retrieved_at=retrieved_at)

    def _nvd(self, params, retrieved_at, relevance):
        import json
        records = json.loads(self._read('GET', NVD, params=params))
        sources, vendor_links = [], []
        for row in records.get('vulnerabilities', [])[:5]:
            cve = row.get('cve', {})
            cve_id = cve.get('id', '')
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve_id, re.I) or cve.get('vulnStatus') == 'Rejected':
                continue
            if 'cveId' in params and cve_id.upper() != params['cveId'].upper():
                continue
            descriptions = cve.get('descriptions') or []
            desc = next((d.get('value', '') for d in descriptions if d.get('lang') == 'en'), '')
            refs = cve.get('references') or []
            tagged = [r.get('url', '') for r in refs if {'Vendor Advisory', 'Patch', 'Release Notes'} & set(r.get('tags', []))]
            tagged = list(dict.fromkeys(u for u in tagged if _vendor_url(u)))[:5]
            source = self._source(provider='NVD', url='https://nvd.nist.gov/vuln/detail/'+cve_id,
                title=cve_id, excerpt=desc, relevance=relevance, cve_id=cve_id,
                published_at=cve.get('published'), modified_at=cve.get('lastModified'),
                advisory_urls=tagged, retrieved_at=retrieved_at)
            if source:
                sources.append(source)
                if relevance == 'IDENTIFIER_MATCH':
                    vendor_links.extend(tagged[:2])
        truncated = records.get('totalResults', len(records.get('vulnerabilities', []))) > 5
        return sources, vendor_links[:2], truncated

    def _osv(self, query, retrieved_at):
        import json
        payload = {'package': {'ecosystem': query.ecosystem, 'name': query.package_name},
                   'version': query.version}
        data = json.loads(self._read('POST', OSV, json=payload))
        sources = []
        for record in data.get('vulns', [])[:5]:
            identifier = record.get('id', '')
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{2,100}', identifier):
                continue
            fixes = []
            for affected in record.get('affected', [])[:8]:
                package = affected.get('package', {})
                if package.get('name') != query.package_name or package.get('ecosystem') != query.ecosystem:
                    continue
                for item in affected.get('ranges', [])[:8]:
                    fixes.extend(e.get('fixed') for e in item.get('events', []) if e.get('fixed'))
            description = record.get('summary') or record.get('details') or identifier
            if fixes:
                description += ' Fixed versions reported by OSV: '+', '.join(sorted(set(fixes))[:8])
            refs = [r.get('url', '') for r in record.get('references', []) if _vendor_url(r.get('url', ''))]
            source = self._source(provider='OSV', url='https://osv.dev/vulnerability/'+identifier,
                title=identifier, excerpt=description, relevance='IDENTIFIER_MATCH',
                published_at=record.get('published'), modified_at=record.get('modified'),
                advisory_urls=refs, retrieved_at=retrieved_at)
            if source:
                sources.append(source)
        return sources, bool(data.get('next_page_token')) or len(data.get('vulns', [])) > 5

    def _page(self, url, title, relevance, retrieved_at, *, provider, focus_terms=()):
        raw = self._read('GET', url, expected='html', vendor_redirects=2 if provider == 'VENDOR_ADVISORY' else 0)
        parser = _VisibleText()
        parser.feed(raw)
        body = _clean(' '.join(parser.parts), 100_000)
        for term in focus_terms:
            at = body.lower().find(term.lower())
            if at >= 0:
                body = body[max(0, at-180):at+2100]
                break
        return self._source(provider=provider, url=url, title=title,
            excerpt=body, relevance=relevance, retrieved_at=retrieved_at)

    def research(self, request: PatchInput) -> ResearchBundle:
        query = request.research_query
        if query.domain != 'NETWORK':
            raise ValueError('Network researcher cannot handle another domain')
        retrieved_at = datetime.now(timezone.utc)
        sources, gaps, vendor_links = [], [], []
        for cve in query.cve_ids:
            try:
                found, links, _ = self._nvd({'cveId': cve.upper()}, retrieved_at, 'IDENTIFIER_MATCH')
                sources.extend(found)
                vendor_links.extend(links)
                if not found:
                    gaps.append('NVD has no usable record for '+cve)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                gaps.append('NVD lookup unavailable for '+cve)
        terms = [x for x in (query.vendor, query.product) if x]
        terms += list(query.keywords)
        if (query.cpe_name or terms) and not query.cve_ids:
            try:
                params = ({'cpeName': query.cpe_name, 'resultsPerPage': 5} if query.cpe_name else
                          {'keywordSearch': ' '.join(terms[:3])[:160], 'resultsPerPage': 5})
                found, _, truncated = self._nvd(params,
                    retrieved_at, 'SEARCH_CANDIDATE')
                sources.extend(found)
                if not found:
                    gaps.append('NVD product search produced no matching candidates')
                if truncated:
                    gaps.append('NVD product search was limited to five candidates')
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                gaps.append('NVD product search unavailable')
        if query.ecosystem and query.package_name and query.version:
            try:
                found, truncated = self._osv(query, retrieved_at)
                sources.extend(found)
                if not found:
                    gaps.append('OSV returned no records for the supplied package and version')
                if truncated:
                    gaps.append('OSV results were limited to the first five records')
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                gaps.append('OSV package lookup unavailable')
        for family in dict.fromkeys(c.family for c in request.capabilities):
            if family in GUIDES:
                url, title = GUIDES[family]
                try:
                    guide = self._page(url, title, 'GENERAL_GUIDANCE', retrieved_at,
                        provider='NETWORK_GUIDE', focus_terms=GUIDE_FOCUS[family])
                    if guide:
                        sources.append(guide)
                except (httpx.HTTPError, ValueError, KeyError, TypeError):
                    gaps.append(f'{family} official guidance unavailable')
        for url in dict.fromkeys(vendor_links):
            if _vendor_url(url):
                try:
                    source = self._page(url, 'Vendor patch/advisory linked by NVD',
                        'IDENTIFIER_MATCH', retrieved_at, provider='VENDOR_ADVISORY')
                    if source:
                        sources.append(source)
                except (httpx.HTTPError, ValueError, KeyError, TypeError):
                    gaps.append('A linked vendor advisory could not be read')
        if not sources:
            gaps.append('No usable public remediation sources retrieved')
        unique = {source.source_id: source for source in sources}
        if len(unique) > 12:
            gaps.append('Research evidence was limited to twelve sources')
        return ResearchBundle(binding=request.binding, query=query, sources=tuple(list(unique.values())[:12]),
            gaps=tuple(gaps), retrieved_at=retrieved_at)


class ResearchRegistry:
    """Add Web, cloud or other domain providers without changing the Patch graph."""
    def __init__(self, providers):
        self.providers = dict(providers)

    def research(self, request: PatchInput) -> ResearchBundle:
        provider = self.providers.get(request.research_query.domain)
        if provider is None:
            raise ValueError('no research provider registered for requested domain')
        return provider.research(request)
