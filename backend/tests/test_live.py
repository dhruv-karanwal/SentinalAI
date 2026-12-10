"""Live Wazuh collector (Wave J): tail alerts.json -> stream -> store -> incidents.

The alert lines below are SYNTHETIC, written in the shape of a Wazuh manager's
``/var/ossec/logs/alerts/alerts.json`` (TEST-NET address, made-up ids).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.platform.bootstrap import open_stores
from app.platform.live import LIVE_SCENARIO, WazuhTailCollector, ingest_once


def _line(n: int, *, ts: str = "2026-12-10T10:00:0{n}.123+0000", level: int = 5) -> str:
    return json.dumps({
        "timestamp": ts.format(n=n),
        "rule": {"level": level, "description": "Logon failure - Unknown user or bad password",
                 "id": "60122", "mitre": {"id": ["T1078"]}},
        "agent": {"id": "001", "name": "teammate-laptop", "ip": "192.0.2.10"},
        "manager": {"name": "sentinel"},
        "id": f"1765360800.{1000 + n}",
        "full_log": f"synthetic logon failure {n}",
        "location": "EventChannel",
    }) + "\n"


def test_reads_only_complete_lines_and_resumes(tmp_path: Path) -> None:
    path = tmp_path / "alerts.json"
    path.write_text(_line(1) + _line(2) + _line(3)[:20], encoding="utf-8")
    collector = WazuhTailCollector(path)
    first = list(collector.messages())
    assert [m["alert"]["alert_id"] for m in first] == ["1765360800.1001", "1765360800.1002"]
    alert = first[0]["alert"]
    assert alert["scenario"] == LIVE_SCENARIO and alert["detector"] == "wazuh"
    assert alert["timestamp"].startswith("2026-12-10T10:00:01.123")
    assert alert["host_ip"] == "192.0.2.10" and alert["severity"] == 5
    assert list(collector.messages()) == []          # partial line is not read yet
    with path.open("a", encoding="utf-8") as handle:
        handle.write(_line(3)[20:] + _line(4))
    assert [m["alert"]["alert_id"] for m in collector.messages()] == [
        "1765360800.1003", "1765360800.1004"]


def test_bad_lines_are_counted_not_dropped_silently(tmp_path: Path) -> None:
    path = tmp_path / "alerts.json"
    path.write_text("not json\n" + json.dumps({"rule": {"id": "1"}}) + "\n" + _line(1),
                    encoding="utf-8")
    collector = WazuhTailCollector(path)
    assert len(list(collector.messages())) == 1
    assert len(collector.rejections) == 2


def test_rotation_restarts_from_the_top(tmp_path: Path) -> None:
    path = tmp_path / "alerts.json"
    path.write_text(_line(1) + _line(2), encoding="utf-8")
    collector = WazuhTailCollector(path)
    assert len(list(collector.messages())) == 2
    path.write_text(_line(5), encoding="utf-8")       # Wazuh rotated the file at midnight
    assert [m["alert"]["alert_id"] for m in collector.messages()] == ["1765360800.1005"]


def test_share_errors_skip_the_poll_and_recover(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "alerts.json"
    path.write_text(_line(1), encoding="utf-8")
    collector = WazuhTailCollector(path)
    real_stat = Path.stat

    def broken(self: Path, **kwargs: object) -> object:
        raise OSError(995, "The I/O operation has been aborted")   # WSL share went away

    monkeypatch.setattr(Path, "stat", broken)
    assert list(collector.messages()) == []
    assert collector.last_error is not None and "995" in collector.last_error
    monkeypatch.setattr(Path, "stat", real_stat)
    assert len(list(collector.messages())) == 1
    assert collector.last_error is None


def test_missing_file_yields_nothing(tmp_path: Path) -> None:
    assert list(WazuhTailCollector(tmp_path / "absent.json").messages()) == []


def test_ingest_once_stores_alerts_and_builds_incidents(tmp_path: Path) -> None:
    path = tmp_path / "alerts.json"
    path.write_text(_line(1) + _line(2), encoding="utf-8")
    stores = open_stores(tmp_path / "platform")
    collector = WazuhTailCollector(path)
    report = ingest_once(stores, collector)
    assert report["stored"] == 2 and report["incidents"] >= 1
    assert {"scenario": LIVE_SCENARIO, "alerts": 2} in stores.repo.list_scenarios()
    assert ingest_once(stores, collector)["stored"] == 0   # nothing new, no rebuild


def test_live_groups_one_agents_alerts_without_an_ip(tmp_path: Path) -> None:
    lines = []
    for n in (1, 2):  # SCA-style alerts: agent name, no agent.ip
        rec = json.loads(_line(n))
        del rec["agent"]["ip"]
        lines.append(json.dumps(rec) + "\n")
    path = tmp_path / "alerts.json"
    path.write_text("".join(lines), encoding="utf-8")
    report = ingest_once(open_stores(tmp_path / "platform"), WazuhTailCollector(path))
    assert report["stored"] == 2 and report["incidents"] == 1
