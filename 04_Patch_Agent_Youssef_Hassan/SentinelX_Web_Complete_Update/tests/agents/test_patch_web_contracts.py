import json
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest

from app.agents.patch.web.contracts import WebPatchInput, WebExecutionReport, WebPatchProposal, WebChangeSet
from app.agents.patch.web.__main__ import main

ROOT = Path('docs/contracts/patch-web-v1')


def test_exported_web_schemas_and_examples_have_resolvable_generated_handoffs():
    for path in ROOT.glob('*.schema.json'):
        Draft202012Validator.check_schema(json.loads(path.read_text()))
    families = sorted((ROOT / 'examples').glob('*.input.json'))
    assert len(families) == 7
    input_schema = json.loads((ROOT / 'input.schema.json').read_text())
    output_schema = json.loads((ROOT / 'execution-report.schema.json').read_text())
    for path in families:
        prefix = path.name.removesuffix('.input.json')
        raw_input = json.loads(path.read_text())
        raw_output = json.loads((ROOT / 'examples' / f'{prefix}.output.json').read_text())
        Draft202012Validator(input_schema).validate(raw_input)
        Draft202012Validator(output_schema).validate(raw_output)
        request = WebPatchInput.model_validate(raw_input)
        output = WebExecutionReport.model_validate(raw_output)
        records = json.loads((ROOT / 'examples' / f'{prefix}.artifacts.json').read_text())['records']
        assert output.core.patch_result.status == 'DONE'
        for ref in output.core.agent_result['artifact_refs']:
            assert ref in records
        for ref in output.web_proposal_refs:
            proposal = WebPatchProposal.model_validate(records[str(ref)]['payload'])
            exact = WebChangeSet.model_validate(records[str(proposal.exact_change_ref)]['payload'])
            assert exact.binding == request.patch.binding
            assert str(proposal.core_proposal_ref) in records
            assert all(str(v) in records for v in proposal.verification_result_refs)


@pytest.mark.parametrize('delivery,expected', [('report', 'REPORT_READY'), ('apply-twin', 'APPLIED')])
def test_standalone_web_cli(tmp_path, capsys, delivery, expected):
    assert main(['--family', 'WEB_SQLI', '--delivery', delivery, '--output', str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['domain'] == 'WEB' and result['status'] == 'DONE'
    assert result['delivery']['status'] == expected
    assert result['rollback_verified']
    assert result['model'] is None
