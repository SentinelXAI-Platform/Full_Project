"""Additive Web specialization; the existing PatchInput/agentic-v1 stay unchanged."""
from pathlib import PurePosixPath
import hashlib
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, model_validator
from ..contracts import Record, PatchInput, ExecutionReport, Binding, Change


def safe_source_path(value: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or '\\' in value or '\x00' in value
        or any(p in ('', '.', '..') for p in value.split('/')) or str(path) != value):
        raise ValueError('source paths must be normalized relative paths')
    return value


class WebEndpoint(Record):
    endpoint_id: UUID
    path: str = Field(min_length=1, max_length=240)
    methods: tuple[str, ...]
    allowed_roles: tuple[str, ...]

    @model_validator(mode='after')
    def valid_route(self):
        if not self.path.startswith('/') or self.path.startswith('//') or '?' in self.path or '#' in self.path:
            raise ValueError('endpoint requires a path, not another origin or query')
        if not self.methods or any(m not in ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS') for m in self.methods):
            raise ValueError('supported explicit HTTP methods required')
        return self


class WebContext(Record):
    origin: str
    component: str = Field(min_length=1)
    build_revision: str = Field(min_length=1)
    framework: str = Field(min_length=1)
    framework_version: str | None = None
    trust_boundary: str = Field(min_length=1)
    endpoints: tuple[WebEndpoint, ...] = Field(min_length=1)
    roles: tuple[str, ...] = Field(min_length=1)
    allowed_change_paths: tuple[str, ...]
    twin_properties: tuple[str, ...] = ()

    @model_validator(mode='after')
    def valid_context(self):
        origin = urlsplit(self.origin)
        if (origin.scheme not in ('http', 'https') or not origin.hostname or origin.username
            or origin.password or origin.path not in ('', '/') or origin.query or origin.fragment
            or any(c.isspace() for c in self.origin)):
            raise ValueError('exact HTTP(S) origin required without credentials or paths')
        origin.port  # Reject malformed/out-of-range explicit ports.
        for path in self.allowed_change_paths:
            safe_source_path(path)
        if len(set(self.allowed_change_paths)) != len(self.allowed_change_paths):
            raise ValueError('duplicate change paths')
        if len({e.endpoint_id for e in self.endpoints}) != len(self.endpoints):
            raise ValueError('duplicate endpoint identities')
        if any(not set(e.allowed_roles) <= set(self.roles) for e in self.endpoints):
            raise ValueError('route roles must resolve in Web context')
        return self


class WebPatchInput(Record):
    schema_version: Literal['sx-patch-web/1.0'] = 'sx-patch-web/1.0'
    patch: PatchInput
    web_context: WebContext
    confirmed_finding_ref: UUID
    current_state_ref: UUID
    required_functionality_ref: UUID
    recovery_context_ref: UUID

    @model_validator(mode='after')
    def consistent_context(self):
        patch, web = self.patch, self.web_context
        if patch.research_query.domain != 'WEB':
            raise ValueError('Web specialization requires research domain WEB')
        if not {self.confirmed_finding_ref, self.current_state_ref,
                self.required_functionality_ref, self.recovery_context_ref} <= set(patch.context_refs):
            raise ValueError('PDF context references must be resolved by the trusted context builder')
        if patch.snapshot:
            if (patch.snapshot.resource != web.component or patch.snapshot.revision != web.build_revision
                or not set(patch.snapshot.owned_fields) <= set(web.allowed_change_paths)):
                raise ValueError('Web component, build or change boundary mismatch')
            for path, value in patch.snapshot.values.items():
                safe_source_path(path)
                if not isinstance(value, str):
                    raise ValueError('Web snapshots contain exact UTF-8 file contents')
        return self


class WebFileChange(Record):
    path: str
    before_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    after_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    unified_diff: str
    change: Change

    @model_validator(mode='after')
    def valid_file(self):
        safe_source_path(self.path)
        if (self.change.field != self.path or not isinstance(self.change.before, str)
            or not isinstance(self.change.after, str)
            or hashlib.sha256(self.change.before.encode()).hexdigest() != self.before_sha256
            or hashlib.sha256(self.change.after.encode()).hexdigest() != self.after_sha256):
            raise ValueError('Web exact change path/content hashes do not match')
        return self


class WebChangeSet(Record):
    binding: Binding
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    base_state_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    files: tuple[WebFileChange, ...]


class WebPreparationContext(Record):
    schema_version: Literal['sx-web-context/1.0'] = 'sx-web-context/1.0'
    request: WebPatchInput
    decision_request_ref: UUID
    result_ref: UUID


class WebPatchProposal(Record):
    """PDF PatchProposal view; references are assigned by the service, not the model."""
    schema_version: Literal['sx-web-proposal/1.0'] = 'sx-web-proposal/1.0'
    proposal_id: UUID
    proposal_version: int = Field(ge=1)
    core_proposal_ref: UUID
    web_context_ref: UUID
    finding_refs: tuple[UUID, ...]
    target_refs: tuple[UUID, ...]
    binding: Binding
    origin: str
    component: str
    build_revision: str
    base_state_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    exact_change_ref: UUID
    repair_rationale: str
    alternatives_and_limits: tuple[str, ...]
    verification_plan: tuple[dict, ...]
    application_plan: tuple[str, ...]
    rollback_plan: tuple[str, ...]
    verification_result_refs: tuple[UUID, ...]


class WebExecutionReport(Record):
    schema_version: Literal['sx-web-execution/1.0'] = 'sx-web-execution/1.0'
    core: ExecutionReport
    web_context_ref: UUID
    web_proposal_refs: tuple[UUID, ...]
