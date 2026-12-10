"""Live collector (Wave J): tail a Wazuh manager's ``alerts.json`` into the platform.

A Wazuh agent on a consenting teammate's laptop sends its events to a Wazuh
manager (here: in WSL Ubuntu). The manager writes one alert per line to
``/var/ossec/logs/alerts/alerts.json``. :class:`WazuhTailCollector` reads the
complete lines added since its last read and normalizes them with the same
AIT-ADS Wazuh mapping the study uses (the AIT-ADS file is Wazuh alerts too),
so storage, enrichment, ATT&CK mapping, triage and the console need no change.

Live alerts land in scenario ``live``. They have **no ground truth**: they are
platform demo material, never study data, and nothing here touches the truth
area or the study split.

The manager's file carries ``timestamp`` (e.g. ``2026-12-10T10:00:01.123+0000``);
``@timestamp`` is only added by Filebeat on the indexer path, so it is copied
over before normalizing. Bad lines become rejections (counted, kept), never
silent drops. A file that shrank was rotated: reading restarts at the top.
"""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from app.detection.triage import TriageConfig, build_and_store
from app.ingestion.alert_normalizer import normalize_ait_ads_record
from app.ingestion.mappings import AitAdsFile
from app.ingestion.records import RawRecord
from app.platform.bootstrap import Stores, open_stores
from app.platform.consumer import consume
from app.platform.stream import ALERTS_TOPIC
from app.schemas.alert import Alert

LIVE_SCENARIO = "live"
LIVE_DATASET = "live-wazuh"
COMMANDS = ("live-ingest",)


class WazuhTailCollector:
    name = "wazuh-live"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.offset = 0
        self.lines_read = 0
        self.rejections: list[dict[str, Any]] = []
        self.last_error: str | None = None

    def messages(self) -> Iterator[dict[str, Any]]:
        try:
            if not self.path.exists():
                return
            if self.path.stat().st_size < self.offset:  # rotated
                self.offset = 0
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read()
        except OSError as exc:  # the \\wsl.localhost share drops while WSL restarts or sleeps
            self.last_error = str(exc)[:300]
            return
        self.last_error = None
        end = chunk.rfind(b"\n") + 1  # only complete lines; a partial one waits
        self.offset += end
        for raw in chunk[:end].splitlines():
            if not raw.strip():
                continue
            self.lines_read += 1
            alert = self._normalize(raw)
            if alert is not None:
                yield {"source": self.name, "alert": alert.model_dump(mode="json")}

    def _normalize(self, raw: bytes) -> Alert | None:
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("alert line is not a JSON object")
        except ValueError as exc:
            self.rejections.append({"line": self.lines_read, "error": str(exc)[:300]})
            return None
        if "@timestamp" not in data and "timestamp" in data:
            data["@timestamp"] = data["timestamp"]
        record = RawRecord(self.path.name, self.lines_read, data)
        result = normalize_ait_ads_record(record, AitAdsFile.WAZUH, scenario=LIVE_SCENARIO,
                                          dataset_name=LIVE_DATASET)
        if isinstance(result, Alert):
            return result
        self.rejections.append({"line": self.lines_read,
                                "error": "; ".join(e.message for e in result.errors)[:300]})
        return None


def ingest_once(stores: Stores, collector: WazuhTailCollector,
                triage: TriageConfig | None = None) -> dict[str, Any]:
    """One poll: new lines -> stream -> store; rebuild live incidents when something was stored."""
    published = 0
    for message in collector.messages():
        stores.stream.publish(ALERTS_TOPIC, message)
        published += 1
    report = consume(stores.stream, stores.repo, stores.index).as_dict()
    incidents = None
    if report["stored"]:
        incidents = build_and_store(stores.repo, LIVE_SCENARIO,
                                    triage or TriageConfig(agent_entity=True))["incidents"]
    return {"published": published, "stored": report["stored"],
            "duplicates": report["duplicates"], "rejected_lines": len(collector.rejections),
            "incidents": incidents, "read_error": collector.last_error}


def add_parsers(sub: Any, default_data_dir: Path) -> None:
    p = sub.add_parser("live-ingest", help="Wave J: tail a Wazuh manager alerts.json into scenario "
                                           "'live' (no ground truth; demo, not study data)")
    p.add_argument("--alerts-file", type=Path, required=True,
                   help=r"e.g. \\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json")
    p.add_argument("--data-dir", type=Path, default=default_data_dir)
    p.add_argument("--interval", type=float, default=5.0, help="seconds between polls (default 5)")
    p.add_argument("--once", action="store_true", help="read what is there, then exit")


def dispatch(args: argparse.Namespace) -> int:
    stores = open_stores(args.data_dir)
    # shortcut: starts at the top each run (upsert skips duplicates); persist the offset if the file grows large
    collector = WazuhTailCollector(args.alerts_file)
    while True:
        report = ingest_once(stores, collector)
        if report["published"] or report["read_error"] or args.once:
            print(json.dumps({"time": time.strftime("%H:%M:%S"), **report}), flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)
