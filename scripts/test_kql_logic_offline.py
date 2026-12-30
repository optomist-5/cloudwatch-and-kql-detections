#!/usr/bin/env python3
"""Tests the filter logic behind the three KQL queries against sample JSONL events
to verify that real findings fire while normal admin/DNS noise gets skipped.
"""
from __future__ import annotations

import argparse
import json
import pathlib

BREAKGLASS_UPNS = {
    "bg-admin-01@example-corp.internal",
    "bg-admin-02@example-corp.internal",
}
RISKY_SCOPES = {
    "Mail.ReadWrite",
    "Files.ReadWrite.All",
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
}


def check_event(ev: dict) -> dict | None:
    etype = ev.get("event_type")
    if etype == "SigninLogs":
        if ev.get("upn") in BREAKGLASS_UPNS and not ev.get("approved_drill", False):
            return {"rule": "01_breakglass_signin", "severity": "CRITICAL", "subject": ev["upn"]}
    elif etype == "AuditLogs":
        op = ev.get("operation", "")
        scopes = set(ev.get("scopes", []))
        if not ev.get("approved_automation", False):
            if op == "Consent to application" and (scopes & RISKY_SCOPES):
                return {"rule": "02_high_risk_oauth_consent", "severity": "HIGH", "subject": ev["actor"]}
            if op == "Add service principal credentials":
                return {"rule": "02_sp_secret_added", "severity": "HIGH", "subject": ev["actor"]}
    elif etype == "DnsEvents":
        if (
            ev.get("qtype") == "TXT"
            and not ev.get("benign_prefix", False)
            and ev.get("txt_count_15m", 0) >= 40
            and ev.get("distinct_subdomains", 0) >= 25
            and ev.get("max_label_len", 0) >= 32
        ):
            return {
                "rule": "03_dns_txt_burst",
                "severity": "MEDIUM",
                "subject": f"{ev['client_ip']} -> {ev['parent_domain']}",
            }
    return None


def run_stream(jsonl_path: pathlib.Path) -> tuple[list[dict], int]:
    alerts: list[dict] = []
    skipped = 0
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        hit = check_event(json.loads(line))
        if hit:
            alerts.append(hit)
        else:
            skipped += 1
    return alerts, skipped


def main() -> int:
    parser = argparse.ArgumentParser(description="Test KQL detection logic against sample JSONL events.")
    parser.add_argument("jsonl_path", type=pathlib.Path)
    args = parser.parse_args()
    alerts, skipped = run_stream(args.jsonl_path)
    print(f"Fired {len(alerts)} alert(s); skipped {skipped} normal/benign event(s):")
    for a in alerts:
        print(f"  [{a['severity']}] {a['rule']} -> {a['subject']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
