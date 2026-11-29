"""Export additive general-source contracts without touching existing handoff schemas."""
import json
from pathlib import Path
from app.agents.patch.web.code.contracts import CodeRepairInput, CodeExecutionReport
from app.agents.patch.web.code.demo import demo_request


def main():
    destination = Path('docs/contracts/patch-web-code-v1')
    destination.mkdir(parents=True, exist_ok=True)
    for name, model in (('code-repair-input', CodeRepairInput), ('code-execution-report', CodeExecutionReport)):
        (destination / (name + '.schema.json')).write_text(json.dumps(model.model_json_schema(), indent=2) + '\n')
    # Placeholder ID is intentional. Select an actual local immutable test image before execution.
    example = demo_request('sha256:' + '0' * 64).model_dump(mode='json')
    (destination / 'input.example.json').write_text(json.dumps(example, indent=2) + '\n')


if __name__ == '__main__':
    main()
