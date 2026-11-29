"""General source-edit contracts; no vulnerability catalogue or expected fixed source."""
from typing import Literal
from uuid import UUID
from pydantic import Field, model_validator
from ...contracts import Record
from ..contracts import WebPatchInput, WebExecutionReport, safe_source_path


def source_path(path):
    safe_source_path(path)
    parts = path.lower().split('/')
    if any(p in ('.git', '.ssh', '.aws', 'node_modules', '.venv') or p.startswith('.env')
           or p.endswith(('.pem', '.key', '.p12')) for p in parts):
        raise ValueError('secret, dependency and repository metadata paths are not source context')
    return path


class SourceEditPolicy(Record):
    capability_id: Literal['web.source_edit'] = 'web.source_edit'
    version: Literal['1'] = '1'
    max_changed_files: int = Field(default=12, ge=1, le=64)
    max_file_bytes: int = Field(default=65536, ge=1, le=262144)
    max_total_bytes: int = Field(default=131072, ge=1, le=1048576)
    existing_paths: tuple[str, ...]
    new_file_slots: tuple[str, ...] = ()


class ContainerCheck(Record):
    check_id: UUID
    kind: Literal['SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY']
    argv: tuple[str, ...] = Field(min_length=1, max_length=40)
    completion_marker: str = Field(pattern=r'^SENTINEL_CHECK_COMPLETE:[A-Za-z0-9_-]{1,80}$')
    timeout_seconds: int = Field(default=20, ge=1, le=120)


class ContainerTestPlan(Record):
    image_id: str = Field(pattern=r'^sha256:[a-f0-9]{64}$')
    trusted_test_files: dict[str, str]
    checks: tuple[ContainerCheck, ...] = Field(min_length=4, max_length=20)
    memory_mb: int = Field(default=256, ge=64, le=2048)

    @model_validator(mode='after')
    def valid_plan(self):
        if not self.trusted_test_files or sum(len(s.encode()) for s in self.trusted_test_files.values()) > 262144:
            raise ValueError('bounded independently reviewed test files required')
        for path in self.trusted_test_files:
            source_path(path)
        if len({c.check_id for c in self.checks}) != len(self.checks):
            raise ValueError('duplicate check IDs')
        if any(not c.argv[0] or any('\x00' in a for a in c.argv) for c in self.checks):
            raise ValueError('explicit argument lists required')
        return self


class CodeRepairInput(Record):
    schema_version: Literal['sx-web-code/1.0'] = 'sx-web-code/1.0'
    web: WebPatchInput
    policy: SourceEditPolicy
    test_plan: ContainerTestPlan

    @model_validator(mode='after')
    def consistent(self):
        patch = self.web.patch
        if patch.snapshot is None:
            raise ValueError('source snapshot required')
        existing, slots = set(self.policy.existing_paths), set(self.policy.new_file_slots)
        if existing & slots or len(existing) != len(self.policy.existing_paths) or len(slots) != len(self.policy.new_file_slots):
            raise ValueError('distinct current files and new-file slots required')
        if existing | slots != set(patch.snapshot.values):
            raise ValueError('file-presence manifest must cover exact source snapshot')
        if slots - set(patch.snapshot.owned_fields) or any(patch.snapshot.values[p] != '' for p in slots):
            raise ValueError('new files require authorized empty source slots')
        for path, text in patch.snapshot.values.items():
            source_path(path)
            if not isinstance(text, str) or '\x00' in text or len(text.encode()) > self.policy.max_file_bytes:
                raise ValueError('source file exceeds context budget')
        if sum(len(s.encode()) for s in patch.snapshot.values.values()) > self.policy.max_total_bytes:
            raise ValueError('source context exceeds budget; select relevant files')
        cap = [c for c in patch.capabilities if c.capability_id == self.policy.capability_id
               and c.version == self.policy.version and c.family == 'WEB_CODE' and c.reviewed and c.supports_rollback]
        if len(cap) != 1 or not set(patch.snapshot.owned_fields) <= set(cap[0].allowed_fields):
            raise ValueError('reviewed generic source-edit capability required')
        expected = {c.check_id: c.kind for c in patch.checks}
        if {c.check_id: c.kind for c in self.test_plan.checks} != expected:
            raise ValueError('independent test plan must match all Patch check IDs/kinds')
        if not {'SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY'} <= set(expected.values()):
            raise ValueError('four independent check kinds required')
        if not {c.source_ref for c in patch.checks} <= set(patch.context_refs):
            raise ValueError('reviewed test expectation refs must be resolved in context')
        if set(self.test_plan.trusted_test_files) & set(patch.snapshot.values):
            raise ValueError('independent tests must not be editable source files')
        return self


class CodeExecutionReport(Record):
    schema_version: Literal['sx-web-code-result/1.0'] = 'sx-web-code-result/1.0'
    web: WebExecutionReport
    code_context_ref: UUID
    sandbox_ready: bool
    verification_limits: tuple[str, ...]
    planning_diagnostics: tuple[str, ...] = ()
