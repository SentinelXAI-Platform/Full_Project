"""Provider-neutral structured model integration. No target tools are exposed."""
from time import monotonic
from uuid import uuid4
from .contracts import Draft, ModelCallRecord
from .integrity import digest


class StructuredModelPlanner:
    """Accept a configured LangChain-compatible chat model or model-gateway adapter.

    The caller configures provider credentials, timeout, retry and token limits.
    Audit sink must be trusted and durable for deployed use. Raw prompts/responses
    are deliberately absent from audit records.
    """
    def __init__(self, model, *, model_name: str, audit_sink):
        self.model = model.with_structured_output(Draft)
        self.model_name = model_name
        self.audit_sink = audit_sink
        self.last_call_id = None

    def propose(self, *, system, context, schema):
        import json
        self.last_call_id = uuid4()
        start = monotonic()
        output_digest = None
        outcome = 'REJECTED'
        try:
            raw = self.model.invoke([
                {'role': 'system', 'content': system},
                {'role': 'user', 'content': json.dumps(context, sort_keys=True)}])
            draft = Draft.model_validate(raw)
            output_digest = digest(draft.model_dump(mode='json'))
            outcome = 'ACCEPTED'
            return draft
        finally:
            self.audit_sink(ModelCallRecord(model_call_id=self.last_call_id,
                planner=self.model_name, input_digest=digest({'system': system, 'context': context, 'schema': schema}),
                output_digest=output_digest, latency_ms=int((monotonic()-start)*1000), outcome=outcome))
