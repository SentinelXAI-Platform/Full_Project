"""Reviewed source transformations. Only registered repairs can execute in the bundled Twin."""
from dataclasses import dataclass
import ast
import json
from ..agent import DraftRejected, assert_proposal_integrity
from ..contracts import Capability, Draft, Proposal, Change
from .contracts import safe_source_path


@dataclass(frozen=True)
class WebRepair:
    family: str
    path: str
    before: str
    after: str
    purpose: str
    alternatives: tuple[str, ...]
    fidelity: tuple[str, ...]
    version: str = '1'

    @property
    def capability_id(self):
        return 'web.' + self.family.removeprefix('WEB_').lower()

    def capability(self):
        return Capability(capability_id=self.capability_id, version=self.version,
            family=self.family, allowed_fields=(self.path,), reviewed=True, supports_rollback=True)


REPAIRS = (
    WebRepair('WEB_ACCESS_CONTROL', 'src/access.py',
        'def can_read(actor, owner):\n    return actor is not None\n',
        'def can_read(actor, owner):\n    return actor == owner or actor == "admin"\n',
        'Enforce server-side ownership or the explicitly permitted administrator role.',
        ('Centralize policy in reviewed middleware if every affected route is covered.',
         'Disable only the affected operation temporarily if no safe code deployment is available.'),
        ('ROLES', 'CONTROLLED_RECORDS')),
    WebRepair('WEB_SQLI', 'src/search.py',
        'def lookup(db, name):\n    return db.execute("SELECT name FROM people WHERE name = \'" + name + "\'").fetchall()\n',
        'def lookup(db, name):\n    return db.execute("SELECT name FROM people WHERE name = ?", (name,)).fetchall()\n',
        'Use a parameterized query at the established SQL trust boundary, preserving literal searches.',
        ('Use an ORM parameter binding when it preserves the same query semantics.',
         'Disable the affected search route temporarily if a compatible fix cannot be deployed.'),
        ('SQLITE', 'HTTP_ROUTES')),
    WebRepair('WEB_XSS', 'src/render.py',
        'def render_message(value):\n    return "<p>" + value + "</p>"\n',
        'from html import escape\n\ndef render_message(value):\n    return "<p>" + escape(value, quote=True) + "</p>"\n',
        'Escape untrusted text at the HTML text boundary; this template is not an attribute or script-context fix.',
        ('Use framework autoescaping for the same HTML text context.',
         'Serve plain text if HTML formatting is not a required feature.'),
        ('HTML_TEXT', 'HTTP_ROUTES')),
    WebRepair('WEB_CSRF', 'src/csrf.py',
        'def allow_write(expected, submitted):\n    return bool(expected)\n',
        'from hmac import compare_digest\n\ndef allow_write(expected, submitted):\n    return bool(expected and submitted) and compare_digest(expected, submitted)\n',
        'Require the session-bound CSRF token for state-changing requests, preserving valid submissions.',
        ('Use the framework built-in CSRF middleware with equivalent route coverage.',
         'Temporarily disable the write operation until verified CSRF protection is deployed.'),
        ('SESSIONS', 'STATE_CHANGES')),
    WebRepair('WEB_COOKIE', 'config/session.json',
        '{"secure": false, "httponly": false, "samesite": "none"}\n',
        '{"secure": true, "httponly": true, "samesite": "lax"}\n',
        'Set reviewed cookie flags for this HTTPS lab flow; real cross-site login requirements need separate compatibility review.',
        ('Use framework session settings with equivalent flags.',
         'Review SameSite=None plus Secure only when a documented cross-site flow requires it.'),
        ('COOKIE_HEADERS', 'HTTPS_ORIGIN')),
    WebRepair('WEB_HEADERS', 'config/headers.json',
        '{"X-Content-Type-Options": "", "X-Frame-Options": ""}\n',
        '{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}\n',
        'Add reviewed response headers for an app whose owner forbids embedding; validate real embedding requirements separately.',
        ('Set equivalent headers at a managed reverse proxy.',
         'Review CSP frame-ancestors when legitimate embedding must be supported.'),
        ('RESPONSE_HEADERS', 'HTTP_ROUTES')),
    WebRepair('WEB_REDIRECT', 'src/redirect.py',
        'def destination(value):\n    return value\n',
        'def destination(value):\n    return value if value in ("/dashboard", "/account") else "/dashboard"\n',
        'Use owner-approved local destinations instead of trusting an arbitrary redirect URL.',
        ('Map opaque destination identifiers to server-owned URLs.',
         'Use an explicit external-origin allowlist if a documented workflow requires external redirects.'),
        ('REDIRECTS', 'HTTP_ROUTES')),
)


def _same_reviewed_source(actual, reviewed, path):
    """Compare syntax/data only; execution always uses registered bytes, never actual."""
    if not isinstance(actual, str) or len(actual) > max(4000, 4 * len(reviewed)):
        return False
    if actual.rstrip('\n') == reviewed.rstrip('\n'):
        return True
    try:
        if path.endswith('.py'):
            return ast.dump(ast.parse(actual), include_attributes=False) == ast.dump(ast.parse(reviewed), include_attributes=False)
        if path.endswith('.json'):
            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError('duplicate config key')
                    result[key] = value
                return result
            left = json.loads(actual, object_pairs_hook=unique_pairs)
            right = json.loads(reviewed, object_pairs_hook=unique_pairs)
            return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return False
    return False


class WebCapabilityRegistry:
    def __init__(self, repairs=REPAIRS):
        self.repairs = {}
        for repair in repairs:
            safe_source_path(repair.path)
            key = (repair.capability_id, repair.version)
            if key in self.repairs:
                raise ValueError('duplicate Web capability version')
            self.repairs[key] = repair

    def for_family(self, family):
        matches = [r for r in self.repairs.values() if r.family == family]
        if len(matches) != 1:
            raise ValueError('supported unique Web repair family required')
        return matches[0]

    def available(self, request):
        return [r for key, r in self.repairs.items() if any(
            (c.capability_id, c.version) == key and c.family == r.family and c.reviewed
            for c in request.patch.capabilities)]

    def validate_draft(self, request, draft: Draft):
        if draft.family == 'GUIDANCE_ONLY':
            return
        repair = self.repairs.get((draft.capability_id, draft.capability_version))
        if repair is None or repair not in self.available(request) or draft.family != repair.family:
            raise DraftRejected('unregistered Web capability or version')
        snapshot = request.patch.snapshot
        if (snapshot is None or len(draft.changes) != 1 or draft.changes[0].field != repair.path
            or repair.path not in request.web_context.allowed_change_paths
            or draft.changes[0].before != snapshot.values.get(repair.path)
            or draft.changes[0].before != repair.before or draft.changes[0].after != repair.after):
            raise DraftRejected('Web change must match the reviewed exact source transformation')

    def materialize_draft(self, request, draft: Draft):
        """Canonicalize formatting/quotes only after exact AST or JSON-data equivalence.

        The model never supplies executable source: even this formatting-tolerant
        selection must match the registered source, then the service copies the
        exact current before and reviewed after bytes for hashing and execution.
        """
        if draft.family == 'GUIDANCE_ONLY':
            return draft
        repair = self.repairs.get((draft.capability_id, draft.capability_version))
        if repair and len(draft.changes) == 1:
            change = draft.changes[0]
            if (change.field == repair.path
                and _same_reviewed_source(change.before, repair.before, repair.path)
                and _same_reviewed_source(change.after, repair.after, repair.path)):
                draft = draft.model_copy(update={'changes': (Change(field=repair.path,
                    before=repair.before, after=repair.after),)})
        self.validate_draft(request, draft)
        return draft

    def validate_proposal(self, request, proposal: Proposal):
        assert_proposal_integrity(proposal)
        if proposal.binding != request.patch.binding:
            raise PermissionError('Web proposal binding mismatch')
        self.validate_draft(request, proposal.draft)

    def model_choices(self, request):
        return [{'family': r.family, 'capability_id': r.capability_id, 'capability_version': r.version,
                 'path': r.path, 'reviewed_after': r.after, 'purpose': r.purpose,
                 'alternatives': r.alternatives} for r in self.available(request)]
