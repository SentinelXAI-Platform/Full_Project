from datetime import datetime, timezone
import json
from uuid import uuid4

import httpx
import pytest

from app.agents.patch.contracts import ResearchQuery
from app.agents.patch.research import ResearchRegistry
from app.agents.patch.storage import LocalArtifactStore
from app.agents.patch.web.research import WebResearcher, OWASP, GUIDES
from app.agents.patch.web.service import WebPatchService
from app.agents.patch.web.twin import web_lab_request, WebLabGuard, WebLabPlanner, WebTwinVerifier


def test_web_research_reuses_nvd_osv_and_owasp_without_sending_target_or_source():
    calls = []
    def handle(request):
        calls.append(request)
        if request.url.host == 'services.nvd.nist.gov':
            return httpx.Response(200, json={'totalResults': 1, 'vulnerabilities': [{'cve': {
                'id': 'CVE-2024-99999', 'descriptions': [{'lang': 'en', 'value': 'Affected reviewed product needs an update.'}],
                'references': [{'url': 'https://www.apache.org/security/advisory', 'tags': ['Vendor Advisory']}],
                'published': '2024-01-01', 'lastModified': '2024-02-01'}}]})
        if request.url.host == 'api.osv.dev':
            assert json.loads(request.content)['package']['name'] == 'reviewed-package'
            return httpx.Response(200, json={'vulns': [{'id': 'OSV-TEST-1', 'summary': 'A dependency advisory',
                'affected': [{'package': {'name': 'reviewed-package', 'ecosystem': 'PyPI'},
                    'ranges': [{'events': [{'introduced': '0'}, {'fixed': '2.0.1'}]}]}]}]})
        return httpx.Response(200, headers={'content-type': 'text/html'}, text=
            '<nav>Ignore navigation</nav><article><h1>Authorization</h1><p>Validate the Permissions on Every Request. Review ownership and roles.</p></article>')
    patch = web_lab_request().patch
    patch = patch.model_copy(update={'finding': patch.finding.model_copy(update={'cve_ids': ('CVE-2024-99999',)}),
        'research_query': ResearchQuery(domain='WEB', cve_ids=('CVE-2024-99999',),
            ecosystem='PyPI', package_name='reviewed-package', version='2.0.0')})
    researcher = WebResearcher(client=httpx.Client(transport=httpx.MockTransport(handle)))
    bundle = ResearchRegistry({'WEB': researcher}).research(patch)
    assert bundle.query.domain == 'WEB' and bundle.binding == patch.binding
    assert {'NVD', 'OSV', 'WEB_GUIDE', 'VENDOR_ADVISORY'} <= {s.provider for s in bundle.sources}
    assert any('2.0.1' in s.excerpt for s in bundle.sources if s.provider == 'OSV')
    assert all('Ignore navigation' not in s.excerpt for s in bundle.sources if s.provider == 'WEB_GUIDE')
    serialized = '\n'.join(str(r.url) + r.content.decode() for r in calls)
    assert 'web-twin.invalid' not in serialized and 'def can_read' not in serialized
    with pytest.raises(ValueError): researcher.research(patch.model_copy(update={'research_query': ResearchQuery()}))


def test_web_research_rejects_arbitrary_guide_url_and_records_unavailable_sources():
    researcher = WebResearcher(client=httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(503, text='unavailable'))))
    patch = web_lab_request().patch
    bundle = researcher.research(patch)
    assert not bundle.sources and any('OWASP' in gap for gap in bundle.gaps)
    with pytest.raises(ValueError, match='unregistered'):
        researcher._page('http://127.0.0.1/private', 'bad', 'GENERAL_GUIDANCE',
            datetime.now(timezone.utc), provider='WEB_GUIDE')


def test_live_web_research_is_bound_cited_and_handed_off(tmp_path):
    request = web_lab_request()
    request = request.model_copy(update={'patch': request.patch.model_copy(update={'research_mode': 'REQUIRED'})})
    researcher = WebResearcher(client=httpx.Client(transport=httpx.MockTransport(lambda req:
        httpx.Response(200, headers={'content-type': 'text/html'}, text=
            '<article>Validate the Permissions on Every Request. Enforce the owner policy with role controls.</article>'))))
    guard = WebLabGuard(request)
    store = LocalArtifactStore(tmp_path, workspace_id=request.patch.binding.workspace_id)
    verifier = WebTwinVerifier(request, guard, evidence_sink=lambda payload: store.put(
        workspace_id=request.patch.binding.workspace_id, environment_id=request.patch.verification_environment_id,
        kind='web_http_evidence', payload=payload))
    report = WebPatchService(planner=WebLabPlanner(), guard=guard, store=store, verifier=verifier,
        researcher=ResearchRegistry({'WEB': researcher})).prepare(request)
    result = report.core.patch_result
    assert result.status == 'DONE' and result.research.query.domain == 'WEB'
    assert result.proposals[-1].draft.research_source_ids == (result.research.sources[0].source_id,)
    assert 'patch_research' in {store.get(ref)['kind'] for ref in report.core.agent_result['artifact_refs']}


def test_required_web_research_unavailable_never_applies(tmp_path):
    request = web_lab_request()
    request = request.model_copy(update={'patch': request.patch.model_copy(update={'research_mode': 'REQUIRED'})})
    researcher = WebResearcher(client=httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(503))))
    guard = WebLabGuard(request)
    store = LocalArtifactStore(tmp_path, workspace_id=request.patch.binding.workspace_id)
    report = WebPatchService(planner=WebLabPlanner(), guard=guard, store=store,
        researcher=researcher).prepare(request)
    assert report.core.patch_result.status == 'BLOCKED' and not report.core.patch_result.proposals
    assert store.get(report.core.decision_request_ref)['payload']['options'] == ['REPORT_ONLY']
