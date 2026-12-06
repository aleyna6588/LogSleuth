"""CSV and JSON report exports."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from .analyzer import AnalysisResult


def export_csv(result: AnalysisResult, destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["line_number", "timestamp", "username", "ip_address", "raw_line"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for event in result.failed_attempts:
            writer.writerow(event.as_dict())
    return path


def export_json(result: AnalysisResult, destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source_name": result.source_name,
        "total_lines": result.total_lines,
        "failed_attempts": result.failed_count,
        "accepted_attempts": result.accepted_count,
        "other_lines": result.other_lines,
        "threshold": result.threshold,
        "flagged_ips": result.flagged_ips,
        "events": [event.as_dict() for event in result.failed_attempts],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path
