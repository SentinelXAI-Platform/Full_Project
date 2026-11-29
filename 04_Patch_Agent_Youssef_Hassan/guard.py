"""Adapter for authoritative context services, evaluated on every dispatch/resume."""
from .contracts import PatchInput


class ResolvedContextGuard:
    def __init__(self, resolver):
        """resolver(binding) must authenticate/authorize and fetch current records.

        Resolve scope, findings, evidence, capability review, normal-use rules and
        snapshot from trusted storage, not the model/browser request. Raise when
        revoked, stale, cross-tenant or unavailable.
        """
        self.resolver = resolver

    def check(self, request):
        current = PatchInput.model_validate(self.resolver(request.binding))
        if current != request:
            raise PermissionError('authoritative context changed; rebuild request')
