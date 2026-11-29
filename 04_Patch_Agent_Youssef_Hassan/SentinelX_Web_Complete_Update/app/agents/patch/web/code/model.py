"""Configurable context for generated code, without changing the legacy Ollama adapter."""
import json
from ...agent import DraftRejected
from ...contracts import Draft
from ...ollama import OllamaModel
from ...planner import StructuredModelPlanner


class SourceOllamaModel(OllamaModel):
    def __init__(self, *, context_tokens=16384, **kwargs):
        super().__init__(**kwargs)
        if not 8192 <= context_tokens <= 65536 or self.max_tokens >= context_tokens:
            raise ValueError('source context must be 8192..65536 tokens and exceed output budget')
        self.context_tokens = context_tokens

    def invoke(self, messages):
        if self.schema is None:
            raise ValueError('structured output schema not configured')
        messages = [dict(m) for m in messages]
        messages[0]['content'] += (
            '\nReturn only Draft JSON matching the supplied schema. Use exact capability_id/version and before contents.'
            '\nchanges[].field is the exact file path from snapshot.values, never a function name.'
            '\nCopy actual retrieved source_id values into research_source_ids; no invented citations.'
            '\nExecutable repair requires a nonempty changes array with full new file contents.'
            '\nOwner acceptance_requirements specify behavior; preserve them when applying general guidance.'
            '\nSchema:\n' + json.dumps(self.schema))
        # Conservative byte bound avoids silently sending entire repositories to a
        # small local context. Exact tokenizer capacity is still model-dependent.
        if len(json.dumps(messages).encode()) > (self.context_tokens - self.max_tokens) * 2:
            raise DraftRejected('selected source/history exceeds local context budget; narrow files or increase context')
        response = self.client.post(self.base_url + '/api/chat', json={
            'model': self.model, 'messages': messages, 'format': self.schema,
            'stream': False, 'think': self.think,
            'options': {'temperature': 0, 'num_predict': self.max_tokens, 'num_ctx': self.context_tokens}})
        response.raise_for_status()
        data = response.json()
        if data.get('done_reason') == 'length':
            raise DraftRejected('local output token budget exhausted; increase output budget or disable native thinking')
        if data.get('done') is not True or data.get('model') != self.model:
            raise ValueError('incomplete or mismatched local model response')
        self.last_usage = {k: data.get(k) for k in ('prompt_eval_count', 'eval_count', 'total_duration')}
        return Draft.model_validate_json(data['message']['content'])


def source_ollama_planner(*, audit_sink, context_tokens=16384, **kwargs):
    model = SourceOllamaModel(context_tokens=context_tokens, **kwargs)
    return StructuredModelPlanner(model, model_name='ollama/' + model.model, audit_sink=audit_sink)
