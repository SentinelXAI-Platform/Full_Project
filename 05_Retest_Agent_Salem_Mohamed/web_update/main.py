"""
main.py
-------
CLI entry point for the SentinelX Retest Agent (Web & Network).

Usage:
    python main.py path/to/task_input.json
    cat task_input.json | python main.py

Options:
    --execute    Also execute registered capabilities deterministically against targets

Exit Codes:
    0 - Task handled successfully (output JSON printed to stdout)
    2 - Input error / cannot be processed
"""

from __future__ import annotations

import json
import sys

from agent import RetestAgent, RetestAgentError


def _load_input() -> dict:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if args:
        with open(args[0], "r", encoding="utf-8") as fh:
            return json.load(fh)
    data = sys.stdin.read()
    if not data.strip():
        print("Error: No input provided. Provide a file path or pipe JSON on stdin.", file=sys.stderr)
        sys.exit(2)
    return json.loads(data)


def main() -> None:
    try:
        raw_input = _load_input()
    except (json.JSONDecodeError, FileNotFoundError, OSError) as exc:
        print(f"Error reading task input: {exc}", file=sys.stderr)
        sys.exit(2)

    agent = RetestAgent()
    try:
        result = agent.handle_task(raw_input)
    except RetestAgentError as exc:
        print(f"Retest agent execution error: {exc}", file=sys.stderr)
        sys.exit(2)

    # Optional deterministic capability execution flag
    if "--execute" in sys.argv:
        proposed_actions = result.get("common_output", {}).get("proposed_actions", [])
        if proposed_actions:
            actions_to_run = [
                {
                    "action_id": f"act-{i+1}",
                    "capability_id": act.get("capability_id"),
                    "parameters": act.get("parameters", {}),
                }
                for i, act in enumerate(proposed_actions)
            ]
            exec_results = agent.execute_capabilities(raw_input, actions_to_run)
            result["executed_capability_results"] = exec_results

    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
