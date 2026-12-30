#!/usr/bin/env python3
"""Checks exported AWS CloudWatch alarms for settings that commonly cause alert fatigue.

Flags:
- 1-of-1 60-second windows on regular infra metrics (tends to flap on brief spikes)
- TreatMissingData set to 'breaching' on non-heartbeat metrics
- Missing 'Owner' or 'Runbook' tags
"""
from __future__ import annotations

import argparse
import json
import pathlib

# Security-event namespaces where alerting on a single event IS expected
SINGLE_EVENT_SECURITY_NAMESPACES = {"CloudTrailMetrics", "SecurityHub"}


def check_alarm(alarm: dict) -> list[str]:
    ns = alarm.get("Namespace", "")
    eval_periods = int(alarm.get("EvaluationPeriods", 1))
    datapoints = int(alarm.get("DatapointsToAlarm", eval_periods))
    period = int(alarm.get("Period", 60))
    missing_mode = alarm.get("TreatMissingData", "missing")
    tags = {t["Key"].lower(): t["Value"] for t in alarm.get("Tags", []) if "Key" in t and "Value" in t}

    notes: list[str] = []

    if ns not in SINGLE_EVENT_SECURITY_NAMESPACES and eval_periods == 1 and datapoints == 1 and period <= 60:
        notes.append("1_of_1_60s_window_likely_to_flap (try 3-of-5 datapoints or a 300s period)")

    if missing_mode == "breaching" and ns not in {"AWS/Route53"}:
        notes.append("missing_data_set_to_breaching (fires false alarms during quiet traffic)")

    if "owner" not in tags:
        notes.append("missing_owner_tag")
    if "runbook" not in tags:
        notes.append("missing_runbook_tag")

    return notes


def check_alarm_file(json_path: pathlib.Path) -> dict[str, list[str]]:
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    flagged: dict[str, list[str]] = {}
    for alarm in payload.get("MetricAlarms", []):
        issues = check_alarm(alarm)
        if issues:
            flagged[alarm["AlarmName"]] = issues
    return flagged


def main() -> int:
    parser = argparse.ArgumentParser(description="Review CloudWatch alarm JSON export for noisy settings.")
    parser.add_argument("json_path", type=pathlib.Path)
    args = parser.parse_args()

    flagged = check_alarm_file(args.json_path)
    print(f"Found {len(flagged)} alarm(s) worth tuning:")
    for name, items in flagged.items():
        print(f"  - {name}: {'; '.join(items)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
