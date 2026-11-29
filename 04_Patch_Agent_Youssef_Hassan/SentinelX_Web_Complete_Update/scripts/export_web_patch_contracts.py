"""Run: .venv/bin/python -m scripts.export_web_patch_contracts (additive Web schemas only)."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.agents.patch.storage import LocalArtifactStore
from app.agents.patch.web.contracts import (WebPatchInput, WebContext, WebEndpoint,
    WebPreparationContext, WebPatchProposal, WebChangeSet, WebFileChange, WebExecutionReport)
from app.agents.patch.web.service import WebPatchService
from app.agents.patch.web.twin import FAMILIES, web_lab_request, WebLabGuard, WebLabPlanner, WebTwinVerifier


def main():
    root = Path(__file__).resolve().parents[1] / 'docs/contracts/patch-web-v1'
    examples = root / 'examples'
    examples.mkdir(parents=True, exist_ok=True)
    for name, cls in [('input', WebPatchInput), ('context', WebContext), ('endpoint', WebEndpoint),
                      ('preparation-context', WebPreparationContext), ('proposal', WebPatchProposal),
                      ('exact-change', WebChangeSet), ('file-change', WebFileChange), ('execution-report', WebExecutionReport)]:
        (root / f'{name}.schema.json').write_text(json.dumps(cls.model_json_schema(), indent=2) + '\n')
    for family in FAMILIES:
        request = web_lab_request(family)
        guard = WebLabGuard(request)
        with TemporaryDirectory(prefix='sx-web-export-') as scratch:
            store = LocalArtifactStore(scratch, workspace_id=request.patch.binding.workspace_id)
            verifier = WebTwinVerifier(request, guard, evidence_sink=lambda payload: store.put(
                workspace_id=request.patch.binding.workspace_id,
                environment_id=request.patch.verification_environment_id, kind='web_http_evidence', payload=payload))
            report = WebPatchService(planner=WebLabPlanner(), guard=guard, store=store, verifier=verifier).prepare(request)
            if report.core.patch_result.status != 'DONE':
                raise RuntimeError('Web example failed verification: ' + family)
            prefix = examples / family.lower()
            prefix.with_suffix('.input.json').write_text(request.model_dump_json(indent=2) + '\n')
            prefix.with_suffix('.output.json').write_text(report.model_dump_json(indent=2) + '\n')
            records = {p.stem: json.loads(p.read_text()) for p in store.root.glob('*.json')}
            prefix.with_suffix('.artifacts.json').write_text(json.dumps({
                'synthetic_example_only': True,
                'note': 'Fixture source_refs and accepted upstream refs are synthetic. Generated Patch output refs resolve within records.',
                'records': records}, indent=2) + '\n')
    print('Exported eight Web schemas and seven self-contained synthetic Patch artifact examples; Network schemas unchanged.')


if __name__ == '__main__':
    main()
