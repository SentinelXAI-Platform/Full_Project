"""Additive Web domain for the existing A04 Patch Agent."""
from .contracts import WebPatchInput, WebContext, WebEndpoint, WebPatchProposal, WebExecutionReport
from .capabilities import WebCapabilityRegistry, WebRepair
from .research import WebResearcher
from .service import WebPatchService, WebPatchApplicationService, ResolvedWebContextGuard

__all__ = ['WebPatchInput', 'WebContext', 'WebEndpoint', 'WebPatchProposal', 'WebExecutionReport',
           'WebCapabilityRegistry', 'WebRepair', 'WebResearcher', 'WebPatchService',
           'WebPatchApplicationService', 'ResolvedWebContextGuard']
