"""Explain one agent decision from the files a matched run already wrote (no model, no store).

For a case of a ``matched-*`` run this rebuilds, per arm (single agent, multi-agent graph), what
the agent did and why its answer looks the way it does: the steps in order (route, tool call,
note, final, bad reply, repair), the notes each graph agent left, the findings, and every claim
and citation marked kept or dropped by the evidence verifier with the verifier's reason.

Sources, all already on disk: ``cases/<n>.checkpoint.json`` (case record, status, score inputs
before and after the verifier, real alert ids), ``cases/<n>.single.json`` and
``cases/<n>.graph.json`` (transcripts, opaque->real id map, verifier detail). The agent's own
opaque ids (``al-...``) are mapped back to the alert ids the console shows.

Kept/dropped is read, not recomputed: a claim is kept when it is in the after-verifier score
inputs; dropped claims take the verifier's reasons in order (``verify_answer`` keeps claim order).
The case kind, phase and case id (which name the truth) are left out: the Study page shows no
per-case labels. What the agents did and what the verifier decided is not a label.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.study.revisions import run_revision

ARMS = ("single", "graph")
RESULT_CHARS = 400
_TOOL_RESULT = re.compile(r"^TOOL RESULT \((?P<tool>[^)]*)\):\s*(?P<body>.*)$", re.S)
_REPAIR = "Your last reply was not valid:"
_NOT_AGENTS = {"supervisor", "verifier"}


class CaseNotFound(LookupError):
    """No checkpoint for that case index in the run."""


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _case_row(record: dict[str, Any]) -> dict[str, Any]:
    # no case kind / phase / case id (they name the truth): the Study page never shows per-case labels
    return {k: record.get(k) for k in ("index", "alerts")}


def list_cases(run_dir: Path) -> list[dict[str, Any]]:
    out = []
    for path in sorted((run_dir / "cases").glob("*.checkpoint.json")):
        record = _load(path)["record"]
        out.append({**_case_row(record),
                    "verdicts": {a: (record.get(a) or {}).get("verdict") for a in ARMS},
                    "status": {a: (record.get(a) or {}).get("status") for a in ARMS}})
    return out


def _real(ids: Any, id_map: dict[str, str]) -> list[str]:
    return [id_map.get(str(i), str(i)) for i in (ids or [])]


def _steps(messages: list[dict[str, Any]], id_map: dict[str, str]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    node = "agent"
    for m in messages:
        role, content = m.get("role"), str(m.get("content", ""))
        if role == "node":
            node = content
        elif role == "user" and content.startswith(_REPAIR):
            error = content[len(_REPAIR):].split(" Reply again")[0].strip()
            steps.append({"agent": node, "action": "repair", "error": error})
        elif role == "user" and (hit := _TOOL_RESULT.match(content)):
            for s in reversed(steps):  # attach the result to the call it answers
                if s["action"] == "call_tool" and "result" not in s:
                    s["result"] = hit["body"][:RESULT_CHARS]
                    break
        elif role == "assistant":
            try:
                reply = json.loads(content)
            except ValueError:
                reply = None
            if not isinstance(reply, dict) or "action" not in reply:
                steps.append({"agent": node, "action": "unparseable", "text": content[:RESULT_CHARS]})
                continue
            step: dict[str, Any] = {"agent": node, "action": reply["action"]}
            if reply["action"] == "route":
                step["to"] = reply.get("agent")
            elif reply["action"] == "call_tool":
                step.update(tool=reply.get("tool"), arguments=reply.get("arguments") or {})
            elif reply["action"] == "note":
                step.update(text=reply.get("text"), alert_ids=_real(reply.get("alert_ids"), id_map))
            elif reply["action"] == "final":
                step["verdict"] = reply.get("verdict")
            steps.append(step)
    return steps


def _claims(before: list[dict[str, Any]], after: list[dict[str, Any]],
            dropped: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kept = list(after)
    reasons = iter(d.get("reason") for d in dropped)
    out = []
    for c in before:
        row = {"alert_id": c.get("record_id"), "kind": c.get("kind"), "field": c.get("field"),
               "value": c.get("value")}
        if c in kept:
            kept.remove(c)
            out.append({**row, "status": "kept", "reason": None})
        else:
            out.append({**row, "status": "dropped", "reason": next(reasons, None)})
    return out


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _summary(arm: dict[str, Any]) -> str:
    cites, claims = arm["citations"], arm["claims"]
    kept_c = sum(c["status"] == "kept" for c in cites)
    kept_cl = [c for c in claims if c["status"] == "kept"]
    parts = [f"Verdict {arm['verdict'] or 'none'}."]
    if arm["status"] != "ok":
        parts.append(f"Status {arm['status']}" + (f" ({arm['error']})." if arm["error"] else "."))
    text = (f"Cited {_plural(len(cites), 'alert')}; the verifier kept {kept_c} of "
            f"{_plural(len(cites), 'citation')} and {len(kept_cl)} of {_plural(len(claims), 'claim')}")
    reasons = sorted({str(c["reason"]) for c in claims if c["status"] == "dropped"})
    n_drop = len(claims) - len(kept_cl)
    parts.append(text + (f" (dropped {n_drop}: {'; '.join(reasons)})." if n_drop else "."))
    effort = [_plural(arm["tool_calls"] or 0, "tool call")]
    if arm["repairs"]:
        effort.append(_plural(arm["repairs"], "repair"))
    if arm["budget_hit"]:
        effort.append(f"budget hit: {arm['budget_hit']}")
    parts.append(", ".join(effort) + ".")
    if arm["agents"]:
        parts.append("Agents: " + ", ".join(arm["agents"]) + ".")
    return " ".join(parts)


def _arm(name: str, record: dict[str, Any], inputs: dict[str, Any], transcript: dict[str, Any]) -> dict[str, Any]:
    status = record.get(name) or {}
    id_map: dict[str, str] = transcript.get("id_map") or {}
    verification = transcript.get("verification") or {}
    before, after = inputs.get(name) or {}, inputs.get(f"{name}+verifier") or {}
    dropped_cites = set(verification.get("dropped_citations") or [])
    final = transcript.get("final") or {}
    arm: dict[str, Any] = {
        "status": status.get("status"), "parse_status": status.get("parse_status"),
        "verdict": status.get("verdict"), "error": status.get("error"),
        "tool_calls": status.get("tool_calls"), "repairs": status.get("repairs"),
        "budget_hit": status.get("budget_hit"),
        "tokens": (status.get("input_tokens") or 0) + (status.get("output_tokens") or 0),
        "agents": list(dict.fromkeys(t for t in transcript.get("trace") or [] if t not in _NOT_AGENTS)),
        "steps": _steps(transcript.get("messages") or [], id_map),
        "notes": [{"agent": n.get("agent"), "text": n.get("text"), "alert_ids": _real(n.get("alert_ids"), id_map)}
                  for n in transcript.get("notes") or []],
        "findings": [{"summary": f.get("summary"), "alert_ids": _real(f.get("alert_ids"), id_map)}
                     for f in final.get("findings") or []],
        "citations": [{"alert_id": c, "status": "dropped" if c in dropped_cites else "kept"}
                      for c in before.get("cited") or []],
        "claims": _claims(before.get("claims") or [], after.get("claims") or [],
                          verification.get("dropped_claims") or []),
    }
    arm["summary"] = _summary(arm)
    return arm


def explain_case(run_dir: Path, index: int) -> dict[str, Any]:
    cases = run_dir / "cases"
    checkpoint = cases / f"{index:03d}.checkpoint.json"
    if index < 0 or not checkpoint.is_file():
        raise CaseNotFound(f"case {index} not in {run_dir.name}")
    point = _load(checkpoint)
    record, inputs = point["record"], point.get("score_inputs") or {}
    manifest = _load(run_dir / "manifest.json")
    arms = {}
    for name in ARMS:
        path = cases / f"{index:03d}.{name}.json"
        arms[name] = _arm(name, record, inputs, _load(path) if path.is_file() else {})
    return {"run": {"run_id": run_dir.name, "scenario": manifest.get("scenario"), "variant": manifest.get("variant"),
                    "truncation": manifest.get("truncation"), "prompt_revision": run_revision(run_dir)},
            "case": _case_row(record), "arms": arms}
