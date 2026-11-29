import json
from pathlib import Path
from typing import Any, Dict

STORE = Path(__file__).resolve().parents[1] / "data" / "learning_state.json"


def load_state() -> Dict[str, Any]:
    if STORE.exists():
        try:
            return json.loads(STORE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"seen_titles": {}, "assessments": 0}


def record_findings(titles: list[str]) -> Dict[str, Any]:
    state = load_state()
    state["assessments"] = int(state.get("assessments") or 0) + 1
    seen = state.setdefault("seen_titles", {})
    for title in titles:
        key = (title or "unknown")[:120]
        seen[key] = int(seen.get(key) or 0) + 1
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return state


def record_memory_proposals(proposals: list[Dict[str, Any]]) -> Dict[str, Any]:
    state = load_state()
    saved = state.setdefault("memory_proposals", [])
    for p in proposals:
        saved.append(p)
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return state
