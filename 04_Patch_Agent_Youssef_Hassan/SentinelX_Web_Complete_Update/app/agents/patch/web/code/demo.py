"""Inputs and independent checks only. No fixed solution or expected-after code."""
from uuid import uuid4
from ...contracts import Capability, Check, ResearchQuery, Snapshot
from ...integrity import snapshot_digest
from ..contracts import WebEndpoint
from ..twin import web_lab_request
from .contracts import CodeRepairInput, SourceEditPolicy, ContainerCheck, ContainerTestPlan

PAGINATION = 'def page_size(value, maximum=100):\n    return int(value)\n'
DOWNLOAD = 'from pathlib import Path\n\ndef download_path(root, name):\n    return str(Path(root) / name)\n'

PAGINATION_CHECKS = '''import sys
from pagination import page_size
kind = sys.argv[1]
if kind == 'SECURITY':
    assert page_size('1000000') == 100, 'unbounded page size'
    assert page_size('-1') == 20, 'negative page size'
elif kind == 'VARIATION':
    for value in (None, '', 'not-a-number', '0'):
        assert page_size(value) == 20, 'invalid input must use safe default'
    assert page_size(None, maximum=5) == 5
elif kind == 'FUNCTIONAL':
    assert page_size('10') == 10
    assert page_size('1') == 1
elif kind == 'COMPATIBILITY':
    assert page_size(30, maximum=50) == 30
    assert page_size('500', maximum=1000) == 500
print(kind, 'checks passed')
print('SENTINEL_CHECK_COMPLETE:' + kind)
'''

DOWNLOAD_CHECKS = '''import sys, tempfile
from pathlib import Path
from download import download_path
kind = sys.argv[1]
with tempfile.TemporaryDirectory() as directory:
    base = Path(directory); root = base / 'files'; root.mkdir()
    (root / 'report.txt').write_text('ok')
    outside = base / 'private'; outside.mkdir()
    (root / 'link').symlink_to(outside, target_is_directory=True)
    def reject(name):
        try:
            value = download_path(str(root), name)
        except (ValueError, PermissionError):
            return
        assert value is None, 'unsafe path was accepted: ' + repr(name)
    if kind == 'SECURITY':
        reject('../private/secret'); reject('/etc/passwd')
    elif kind == 'VARIATION':
        reject('%2e%2e/private/secret'); reject('link/secret'); reject('bad' + chr(0))
    elif kind == 'FUNCTIONAL':
        assert Path(download_path(str(root), 'report.txt')) == root / 'report.txt'
    elif kind == 'COMPATIBILITY':
        (root / 'sub').mkdir()
        assert Path(download_path(str(root), 'sub/new.txt')) == root / 'sub/new.txt'
print(kind, 'checks passed')
print('SENTINEL_CHECK_COMPLETE:' + kind)
'''


def demo_request(image_id, name='pagination', research_mode='OFF'):
    if name not in ('pagination', 'path-traversal'):
        raise ValueError('unknown example')
    web = web_lab_request()
    patch = web.patch
    pagination = name == 'pagination'
    path = 'pagination.py' if pagination else 'download.py'
    source = PAGINATION if pagination else DOWNLOAD
    cause = ('Untrusted page size is converted without bounding or invalid-input handling.' if pagination
        else 'Untrusted download path can escape the allowed root through traversal, encoding or symlinks.')
    rules = (('page_size accepts numbers or decimal strings; valid positive sizes are capped at maximum.',
        'Invalid, missing, zero or negative input uses min(20, maximum); maximum is a positive server setting.')
        if pagination else ('download_path returns an absolute path beneath root for local relative filenames.',
        'Decode URL encoding once; reject absolute paths, NUL, traversal and symlink escape with ValueError, PermissionError or None.',
        'Preserve safe nested paths and paths to files not created yet.'))
    checks = tuple(Check(check_id=uuid4(), kind=kind, description=description,
        expectation=description, source_ref=uuid4()) for kind, description in (
        ('SECURITY', 'Reject or safely bound the confirmed malicious input.'),
        ('VARIATION', 'Handle malformed inputs and bypass variants from owner requirements.'),
        ('FUNCTIONAL', 'Preserve ordinary legitimate input behavior.'),
        ('COMPATIBILITY', 'Preserve supported alternate arguments and nested/extended valid inputs.')))
    resource, revision = 'generated-web-demo/' + name, 'source-v1'
    values = {path: source}
    snapshot = Snapshot(resource=resource, revision=revision, values=values, owned_fields=(path,),
        observed_at=patch.snapshot.observed_at, digest=snapshot_digest(resource, revision, values))
    patch = patch.model_copy(update={'objective': 'Repair the confirmed Web code defect: ' + cause,
        'finding': patch.finding.model_copy(update={'root_cause': cause}), 'snapshot': snapshot,
        'normal_use_rules': rules, 'repair_guidance': (), 'checks': checks,
        'context_refs': patch.context_refs + tuple(c.source_ref for c in checks),
        'capabilities': (Capability(capability_id='web.source_edit', version='1', family='WEB_CODE',
            allowed_fields=(path,), reviewed=True, supports_rollback=True),),
        'max_duration_seconds': 900, 'research_mode': research_mode,
        'research_query': ResearchQuery(domain='WEB', keywords=('input validation',) if pagination else ('file', 'path'))})
    context = web.web_context.model_copy(update={'component': resource, 'build_revision': revision,
        'framework': 'Python standard-library Web handler helper; no external packages',
        'trust_boundary': 'Untrusted HTTP request input to server-side helper',
        'allowed_change_paths': (path,), 'roles': ('user',),
        'endpoints': (WebEndpoint(endpoint_id=uuid4(), path='/items' if pagination else '/download',
            methods=('GET',), allowed_roles=('user',)),), 'twin_properties': ('ISOLATED_CODE_TESTS',)})
    web = web.model_copy(update={'patch': patch, 'web_context': context})
    return CodeRepairInput(web=web, policy=SourceEditPolicy(existing_paths=(path,)),
        test_plan=ContainerTestPlan(image_id=image_id,
            trusted_test_files={'assertions.py': PAGINATION_CHECKS if pagination else DOWNLOAD_CHECKS},
            checks=tuple(ContainerCheck(check_id=c.check_id, kind=c.kind,
                completion_marker='SENTINEL_CHECK_COMPLETE:' + c.kind,
                argv=('python', '/checks/assertions.py', c.kind)) for c in checks)))
