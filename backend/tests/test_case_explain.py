"""Explanations of agent decisions from matched-run files (app.study.case_explain) and its API routes.

The run folder below is SYNTHETIC, written in the shapes the matched runner writes
(manifest.json, cases/<n>.checkpoint.json, <n>.single.json, <n>.graph.json).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.auth import Role
from app.study.case_explain import CaseNotFound, explain_case, list_cases
from tests.test_api import PASSWORD, client, services, token  # noqa: F401  (fixtures)
from tests.test_variants import processed  # noqa: F401  (fixture)

KEPT = {"record_id": "real-1", "field": "raw_log_line", "value": "Failed password for root", "kind": "quote"}
BAD = {"record_id": "real-2", "field": "rule_id", "value": "999", "kind": "field_value"}


def _msg(role: str, content: object) -> dict[str, str]:
    return {"role": role, "content": content if isinstance(content, str) else json.dumps(content)}


def write_run(root: Path, name: str = "matched-synth", model: str = "qwen") -> Path:
    run = root / name
    cases = run / "cases"
    cases.mkdir(parents=True)
    (run / "manifest.json").write_text(json.dumps({
        "scenario": "synthetic", "variant": "fused", "truncation": "spread",
        "model": {"model_ids": {"single": model, "graph": model}},
        "prompt_versions": {"single": "m5-v3", "graph": "wave-c-v2"}, "cases": [{}]}))
    arm = {"status": "ok", "parse_status": "ok", "verdict": "attack", "error": None, "tool_calls": 1,
           "repairs": 0, "budget_hit": None, "input_tokens": 100, "output_tokens": 20}
    (cases / "000.checkpoint.json").write_text(json.dumps({
        "case_id": "synthetic:attack:brute_force",
        "record": {"index": 0, "case_id": "synthetic:attack:brute_force", "kind": "attack",
                   "phase": "brute_force", "alerts": 2,
                   "single": {**arm, "parse_status": "repaired", "repairs": 1}, "graph": arm},
        "score_inputs": {"single": {"cited": ["real-1", "real-2"], "claims": [KEPT, BAD]},
                         "single+verifier": {"cited": ["real-1", "real-2"], "claims": [KEPT]},
                         "graph": {"cited": ["real-1"], "claims": [KEPT]},
                         "graph+verifier": {"cited": ["real-1"], "claims": [KEPT]}}}))
    id_map = {"al-aaa": "real-1", "al-bbb": "real-2"}
    final = {"action": "final", "verdict": "attack",
             "findings": [{"summary": "Repeated failed root logins.", "alert_ids": ["al-aaa", "al-bbb"],
                           "claims": []}]}
    (cases / "000.single.json").write_text(json.dumps({
        "case_id": "synthetic:attack:brute_force", "id_map": id_map, "final": final,
        "verification": {"citations_kept": 2, "citations_dropped": 0, "claims_checked": 2, "claims_kept": 1,
                         "claims_dropped": 1, "dropped_citations": [],
                         "dropped_claims": [{"record_id": "real-2", "kind": "field_value", "field": "rule_id",
                                             "reason": "value differs from record"}]},
        "messages": [
            _msg("system", "You are a security analyst ..."),
            _msg("user", "Case window length: 60 seconds."),
            _msg("assistant", {"action": "call_tool", "tool": "list_alerts", "arguments": {"detector": "wazuh"}}),
            _msg("user", "TOOL RESULT (list_alerts): {\"total\": 2}"),
            _msg("assistant", "not json at all"),
            _msg("user", "Your last reply was not valid: Expecting value. Reply again with exactly one JSON object"),
            _msg("assistant", final)]}))
    (cases / "000.graph.json").write_text(json.dumps({
        "case_id": "synthetic:attack:brute_force", "id_map": id_map, "final": {**final, "findings": [
            {"summary": "Brute force on root.", "alert_ids": ["al-aaa"], "claims": []}]},
        "trace": ["supervisor", "log_analysis", "supervisor", "report_generation", "verifier"],
        "notes": [{"n": 1, "agent": "log_analysis", "text": "Many failed root logins.", "alert_ids": ["al-aaa"]}],
        "verification": {"citations_kept": 1, "citations_dropped": 0, "claims_checked": 1, "claims_kept": 1,
                         "claims_dropped": 0, "dropped_citations": [], "dropped_claims": []},
        "messages": [
            _msg("node", "supervisor"), _msg("system", "You coordinate ..."), _msg("user", "Notes so far: none."),
            _msg("assistant", {"action": "route", "agent": "log_analysis"}),
            _msg("node", "log_analysis"), _msg("system", "You are the log_analysis agent"),
            _msg("assistant", {"action": "call_tool", "tool": "get_raw_log", "arguments": {"alert_id": "al-aaa"}}),
            _msg("user", "TOOL RESULT (get_raw_log): {\"lines\": [\"Failed password for root\"]}"),
            _msg("assistant", {"action": "note", "text": "Many failed root logins.", "alert_ids": ["al-aaa"]}),
            _msg("node", "supervisor"),
            _msg("assistant", {"action": "route", "agent": "report_generation"}),
            _msg("node", "report_generation"),
            _msg("assistant", final)]}))
    return run


def test_graph_explanation_lists_each_agent_step_in_order(tmp_path: Path) -> None:
    graph = explain_case(write_run(tmp_path), 0)["arms"]["graph"]
    assert graph["agents"] == ["log_analysis", "report_generation"]
    assert [(s["agent"], s["action"]) for s in graph["steps"]] == [
        ("supervisor", "route"), ("log_analysis", "call_tool"), ("log_analysis", "note"),
        ("supervisor", "route"), ("report_generation", "final")]
    assert graph["steps"][0]["to"] == "log_analysis"
    assert graph["steps"][1]["tool"] == "get_raw_log"
    assert graph["steps"][1]["result"].startswith('{"lines"')
    assert graph["steps"][2]["alert_ids"] == ["real-1"]  # opaque ids mapped back to the alert ids
    assert graph["notes"] == [{"agent": "log_analysis", "text": "Many failed root logins.", "alert_ids": ["real-1"]}]


def test_claims_are_marked_kept_or_dropped_with_the_verifier_reason(tmp_path: Path) -> None:
    single = explain_case(write_run(tmp_path), 0)["arms"]["single"]
    assert single["claims"] == [
        {"alert_id": "real-1", "kind": "quote", "field": "raw_log_line", "value": "Failed password for root",
         "status": "kept", "reason": None},
        {"alert_id": "real-2", "kind": "field_value", "field": "rule_id", "value": "999",
         "status": "dropped", "reason": "value differs from record"}]
    assert single["findings"] == [{"summary": "Repeated failed root logins.", "alert_ids": ["real-1", "real-2"]}]
    assert single["citations"] == [{"alert_id": "real-1", "status": "kept"}, {"alert_id": "real-2", "status": "kept"}]


def test_single_explanation_shows_the_repair_and_the_bad_reply(tmp_path: Path) -> None:
    steps = explain_case(write_run(tmp_path), 0)["arms"]["single"]["steps"]
    assert [s["action"] for s in steps] == ["call_tool", "unparseable", "repair", "final"]
    assert steps[1]["text"] == "not json at all"
    assert steps[2]["error"] == "Expecting value."
    assert all(s["agent"] == "agent" for s in steps)


def test_summary_is_a_plain_sentence_built_from_the_record(tmp_path: Path) -> None:
    out = explain_case(write_run(tmp_path), 0)
    assert out["arms"]["single"]["summary"] == (
        "Verdict attack. Cited 2 alerts; the verifier kept 2 of 2 citations and 1 of 2 claims "
        "(dropped 1: value differs from record). 1 tool call, 1 repair.")
    assert out["arms"]["graph"]["summary"] == (
        "Verdict attack. Cited 1 alert; the verifier kept 1 of 1 citation and 1 of 1 claim. "
        "1 tool call. Agents: log_analysis, report_generation.")
    assert out["case"] == {"index": 0, "alerts": 2}
    assert out["run"]["prompt_revision"] == "m5-v3+wave-c-v2"


def test_list_cases_and_missing_case(tmp_path: Path) -> None:
    run = write_run(tmp_path)
    assert list_cases(run) == [{"index": 0, "alerts": 2,
                                "verdicts": {"single": "attack", "graph": "attack"},
                                "status": {"single": "ok", "graph": "ok"}}]
    with pytest.raises(CaseNotFound):
        explain_case(run, 7)


def test_explain_routes_need_sign_in_and_stay_inside_the_runs_dir(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    runs = tmp_path / "runs"
    write_run(runs)
    write_run(runs, "matched-fakerun", model="fake")
    monkeypatch.setenv("SENTINEL_RUNS_DIR", str(runs))
    h = token(client, Role.ANALYST)
    assert client.get("/study/runs/matched-synth/cases").status_code == 401
    assert client.get("/study/runs/matched-synth/cases", headers=h).json()["cases"][0]["index"] == 0
    body = client.get("/study/runs/matched-synth/cases/0/explain", headers=h).json()
    assert body["arms"]["graph"]["agents"] == ["log_analysis", "report_generation"]
    assert "not paper results" in body["label"]
    for word in ("brute_force", "synthetic:attack", '"kind": "attack"', "event_label", "time_label"):
        assert word not in json.dumps(body)  # no per-case labels on the Study page
    assert client.get("/study/runs/matched-synth/cases/7/explain", headers=h).status_code == 404
    assert client.get("/study/runs/matched-fakerun/cases", headers=h).status_code == 404  # plumbing runs hidden
    for bad in ("..%2Fruns", "other-synth", "matched-..", "matched-a%5Cb"):
        assert client.get(f"/study/runs/{bad}/cases", headers=h).status_code == 404
