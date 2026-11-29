"""Web provider for the existing ResearchRegistry; never sends source code or origin URLs."""
from datetime import datetime, timezone
from html.parser import HTMLParser
import httpx

from ..contracts import ResearchBundle
from ..research import NetworkResearcher, _clean

OWASP = 'https://cheatsheetseries.owasp.org/cheatsheets/'
GUIDES = {
    'WEB_ACCESS_CONTROL': ('Authorization_Cheat_Sheet.html', 'Validate the Permissions on Every Request'),
    'WEB_SQLI': ('SQL_Injection_Prevention_Cheat_Sheet.html', 'Prepared Statements'),
    'WEB_XSS': ('Cross_Site_Scripting_Prevention_Cheat_Sheet.html', 'Output Encoding'),
    'WEB_CSRF': ('Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html', 'Synchronizer Token'),
    'WEB_COOKIE': ('Session_Management_Cheat_Sheet.html', 'Secure Attribute'),
    'WEB_HEADERS': ('HTTP_Headers_Cheat_Sheet.html', 'X-Content-Type-Options'),
    'WEB_REDIRECT': ('Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html', 'Preventing Unvalidated Redirects'),
}


class _ArticleText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.article, self.skip, self.parts, self.fallback = False, 0, [], []

    def handle_starttag(self, tag, attrs):
        if tag == 'article':
            self.article = True
        if tag in ('script', 'style', 'nav', 'header', 'footer', 'aside'):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'nav', 'header', 'footer', 'aside'):
            self.skip = max(0, self.skip - 1)
        if tag == 'article':
            self.article = False

    def handle_data(self, data):
        if not self.skip:
            self.fallback.append(data)
            if self.article:
                self.parts.append(data)


class WebResearcher(NetworkResearcher):
    """Reuse bounded NVD/OSV and selected vendor-advisory readers; add fixed OWASP sources.

    The superclass only receives public identifiers and no capabilities, so it
    cannot fetch Network guides. No source/config, credential or target origin is sent.
    """
    def _page(self, url, title, relevance, retrieved_at, *, provider, focus_terms=()):
        if provider != 'WEB_GUIDE':
            return super()._page(url, title, relevance, retrieved_at, provider=provider, focus_terms=focus_terms)
        if url not in {OWASP + filename for filename, _ in GUIDES.values()}:
            raise ValueError('unregistered Web research URL')
        parser = _ArticleText()
        parser.feed(self._read('GET', url, expected='html'))
        body = _clean(' '.join(parser.parts or parser.fallback), 100_000)
        for term in focus_terms:
            at = body.lower().find(term.lower())
            if at >= 0:
                body = body[max(0, at - 80):at + 2200]
                break
        return self._source(provider=provider, url=url, title=title, excerpt=body,
            relevance=relevance, retrieved_at=retrieved_at)

    def research(self, request):
        if request.research_query.domain != 'WEB':
            raise ValueError('Web researcher requires domain WEB')
        public = request.model_copy(update={
            'research_query': request.research_query.model_copy(update={'domain': 'NETWORK'}),
            'capabilities': (),
        })
        base = super().research(public)
        at = datetime.now(timezone.utc)
        sources, gaps = list(base.sources), list(base.gaps)
        for family in dict.fromkeys(c.family for c in request.capabilities):
            entry = GUIDES.get(family)
            if not entry:
                continue
            filename, focus = entry
            try:
                source = self._page(OWASP + filename, 'OWASP ' + filename.removesuffix('.html').replace('_', ' '),
                    'GENERAL_GUIDANCE', at, provider='WEB_GUIDE', focus_terms=(focus,))
                if source:
                    sources.append(source)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                gaps.append(f'{family} OWASP guidance unavailable')
        unique = list({s.source_id: s for s in sources}.values())
        if unique:
            gaps = [g for g in gaps if g != 'No usable public remediation sources retrieved']
        if len(unique) > 12:
            gaps.append('Web research evidence was limited to twelve sources')
        return ResearchBundle(binding=request.binding, query=request.research_query,
            sources=tuple(unique[:12]), gaps=tuple(dict.fromkeys(gaps)), retrieved_at=at)
