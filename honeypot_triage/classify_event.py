#!/usr/bin/env python3
"""Simple triage helper for isolated decoy / honeypot events."""
from __future__ import annotations

REQUIRED_KEYS = {"timestamp_utc", "sensor_zone", "source_scope", "src_ip", "protocol", "attck_technique"}


def classify_decoy_hit(event: dict) -> str:
    missing = REQUIRED_KEYS - set(event.keys())
    if missing:
        raise ValueError(f"Missing required field(s): {sorted(missing)}")

    # Internal traffic hitting a decoy shouldn't happen during normal operations
    if event["source_scope"] == "internal" or event["sensor_zone"] == "internal-canary-vlan":
        return "escalate"

    # External scanner IP also seen attempting SSO logins
    if event.get("seen_in_idp_logs", False):
        return "escalate"

    if int(event.get("attempts_15m", 1)) >= 25:
        return "enrich"

    return "suppress"
