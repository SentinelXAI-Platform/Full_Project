"""A04 Patch: proposal generation, independent preverification and typed handoffs."""
from .agent import build_patch_graph, run_patch
from .contracts import PatchInput, PatchResult, Proposal
from .service import PatchService
from .application import PatchApplicationService
from .research import NetworkResearcher, ResearchRegistry

__all__ = ['build_patch_graph', 'run_patch', 'PatchInput', 'PatchResult', 'Proposal',
           'PatchService', 'PatchApplicationService', 'NetworkResearcher', 'ResearchRegistry']
