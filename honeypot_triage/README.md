# Lab Honeypot Setup & Triage Rules

If you put a low-interaction honeypot on an internet-facing IP and send every hit straight to a ticket queue, random port scanners flood the queue in ten minutes.

In a lab or internal network, I separate decoy hits into three buckets:
1. **Ignore / Log Only (`suppress`):** Single external internet probes hitting an isolated DMZ decoy.
2. **Blocklist Feed (`enrich`):** 25+ brute-force attempts from the same external IP in 15 minutes. Good for threat-intel correlation, still no reason to page an analyst by itself.
3. **Open a Ticket (`escalate`):** Any **internal** host touching an internal VLAN decoy (since regular workstations have no business connecting to a decoy IP), or an external IP that also shows up trying to log into SSO / Entra ID.

**Lab Safety Rule:** Keep decoy containers on an isolated VLAN with outbound traffic blocked by default, and never put real hostnames, certs, or passwords on them.
