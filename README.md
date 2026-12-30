# CloudWatch Alarm Checks & Sentinel KQL Queries

Scripts and detection queries focused on cutting down noisy alerts without blinding the queue.

One of my favorite tasks during my GRC/security internship was cleaning up noisy AWS CloudWatch alarms across client accounts. Several alerts were firing on single 60-second spikes or missing-data gaps, which trained people to tune them out. As I started working through Microsoft Sentinel KQL labs and TryHackMe's SOC Level 1 path, I ran into the same issue on the SIEM side: writing a query for suspicious activity is straightforward, but keeping routine admin work, SPF lookups, or scheduled drills from paging someone at 2 AM is what makes a rule usable.

Everything in this repo uses synthetic logs and `@example-corp.internal` placeholders.

## What's Inside

1. **CloudWatch Alarm Checker (`scripts/check_cloudwatch_alarms.py`):** Scans an exported `MetricAlarms` JSON file for three settings that drove the most false alarms in practice: 1-of-1 60-second evaluation windows on regular performance metrics, `TreatMissingData` set to `breaching` on quiet metrics, and paging alarms missing `Owner` or `Runbook` tags.
2. **Sentinel KQL Queries + Local Test Script (`queries/*.kql`, `scripts/test_kql_logic_offline.py`):**
   - `01_breakglass_signin.kql` (`T1078.004`): Alerts when a break-glass admin logs in outside an approved quarterly test window.
   - `02_high_risk_oauth_or_sp_secret.kql` (`T1528` / `T1098.001`): Catches OAuth consent grants for risky Graph permissions (`Mail.ReadWrite`, `Directory.ReadWrite.All`) or new secrets added to service principals, while skipping basic `User.Read` logins.
   - `03_dns_txt_burst.kql` (`T1071.004`): Flags bursts of long `TXT` lookups to a single domain while ignoring normal `_dmarc`, `_spf`, `_domainkey`, and `_acme-challenge` records.
3. **Lab Honeypot Alert Filter (`honeypot_triage/`):** A small classifier and note on handling isolated decoy/honeypot hits so background internet port scans don't flood the ticket queue, while any internal east-west connection to a decoy gets escalated right away.

## Summary Table

| File | Where It Applies | What It Looks For | How It Cuts False Positives |
| :--- | :--- | :--- | :--- |
| `scripts/check_cloudwatch_alarms.py` | AWS CloudWatch exports | Flapping alarms & untagged pages | Flags 1-minute single-point alarms and `TreatMissingData: breaching` |
| `queries/01_breakglass_signin.kql` | Sentinel `SigninLogs` | Break-glass account use (`T1078.004`) | Uses a `leftanti` join against a scheduled drill watchlist |
| `queries/02_high_risk_oauth_or_sp_secret.kql` | Sentinel `AuditLogs` | Risky OAuth grants & app secrets (`T1528`) | Filters out basic `User.Read` consent and approved deploy tools |
| `queries/03_dns_txt_burst.kql` | Sentinel `DnsEvents` | Possible DNS TXT tunneling (`T1071.004`) | Ignores `_dmarc.`, `_spf.`, `_domainkey.`, and `_acme-challenge.` |
| `honeypot_triage/classify_event.py` | Isolated lab decoy logs | Brute-force & lateral movement (`T1110`) | Drops 1-off external scans; escalates internal VLAN touches or IdP matches |

## Running Tests Locally

```bash
# Run all unit tests (uses standard library unittest)
PYTHONPATH=. python3 -m unittest discover -s tests -v

# Check the sample CloudWatch alarms file
python3 scripts/check_cloudwatch_alarms.py fixtures/sample_cloudwatch_alarms.json

# Test the detection rules against a mix of bad events and normal background noise
python3 scripts/test_kql_logic_offline.py fixtures/sample_log_stream.jsonl
```
