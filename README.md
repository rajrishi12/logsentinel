# LogSentinel

**Offline, explainable security log triage for authentication and authorization events.**

LogSentinel reads bounded JSON Lines (JSONL) logs, validates each event, and identifies suspicious activity with configurable rolling-window rules. It produces a human-readable incident summary or machine-readable JSON. It is a defensive learning project, not a production IDS or a tool for interacting with external systems.

## Quick start

Requires Python 3.10+; no runtime third-party dependencies, accounts, API keys, or network access.

```sh
python -m logsentinel examples/synthetic.jsonl
python -m logsentinel examples/synthetic.jsonl --format json
python -m logsentinel examples/synthetic.jsonl --window-minutes 5 --failure-threshold 3
python -m unittest discover -s tests -v
```

Optional: `python -m pip install .` installs the `logsentinel` command. It may need build dependencies if they are not already installed; the commands above work directly from a checkout without installing anything.

The included demo is entirely synthetic; all IP addresses are reserved for documentation.

## Example results

```text
LOGSENTINEL | DEFENSIVE TRIAGE REPORT
Signals are hypotheses, not proof of compromise.
Rows: 17 | Valid: 14 | Blank: 1 | Rejected: 2
Alerts: 4 (0 omitted by report limit)
[MEDIUM] ... repeated_failures | src-1 / acct-1
[HIGH] ... success_after_failures | src-1 / acct-1
[HIGH] ... password_spray_signal | src-2 / multiple accounts
[MEDIUM] ... repeated_denials | src-3 / acct-5
Input issues: invalid_json=1, missing_required_field=1
```

Every actual alert includes a UTC timestamp, count, window, and actionable mitigation. A complete [sample JSON report](examples/sample-report.json) is included for exploring the schema.

## Detection rules

| Rule | Default | Severity | What to investigate |
| --- | --- | --- | --- |
| Repeated failures | 5 failures per account/source within 10 minutes | Medium | Authentication attempts, throttling, MFA |
| Password-spray signal | 4 distinct accounts with a failure from one source within 10 minutes | High | Shared gateways, unusual cross-account activity |
| Success after failures | A successful login after 5 failures for the same account/source within 10 minutes | High | Verify successful login and review active sessions |
| Repeated denials | 3 access-denied events per account/source within 10 minutes | Medium | Authorization policy and least privilege |

Threshold flags: `--window-minutes`, `--failure-threshold`, `--spray-threshold`, `--denial-threshold`. Window accepts 1–1440 minutes, each count threshold accepts 2–1000. High severity prioritizes human review; it does not declare an incident confirmed. Failure and denial rules emit on threshold crossings rather than every subsequent matching event. The success rule consumes its group of prior failures on the first success; spray counts distinct accounts instead of raw rows.

## Input contract

Each nonblank line is a JSON object:

```json
{"timestamp":"2026-01-01T09:00:00Z","account":"demo-a","source_ip":"192.0.2.10","event":"login_failure"}
```

- `timestamp`: ISO-style date/time with timezone, normalized to UTC. Out-of-order input is sorted chronologically; equal timestamps retain input order.
- `account`: nonempty printable string, max 128 characters. Use synthetic account identifiers.
- `source_ip`: valid IPv4 or IPv6 address. Equivalent IPv6 representations are canonicalized.
- `event`: `login_failure`, `login_success`, `access_denied`, or `request_ok`.

Extra fields are ignored; duplicate JSON keys and nonstandard numeric constants are rejected. Blank rows are counted separately. Rejected lines record only their number and stable reason code, never the raw payload. Rows over 4096 bytes are rejected and safely drained; files exceeding 50,000 rows or 64 MiB fail without a partial report. At most 1000 alerts and 20 example input issues are displayed, with full counters indicating omitted records. Exit 0 means analysis completed (not that no signals exist); exit 2 means invalid arguments, unreadable input, or a hard input limit.

## Architecture

```mermaid
flowchart LR
  A["Local synthetic JSONL"] --> B["Bounded UTF-8 parser"]
  B --> C["UTC normalization + validation"]
  C --> D["Time sort + rolling window rules"]
  D --> E["Pseudonymized alerts"]
  B --> F["Controlled rejection counts"]
  E --> G["Text / JSON report"]
  F --> G
```

The rule engine uses deques and counters for efficient rolling-window tracking after chronological sorting. `logsentinel/core.py` contains the parser, configuration, rules, and report generator; `logsentinel/__main__.py` is the CLI. Tests cover the entry point, malformed data, rolling-window boundary, out-of-order timestamps, distinct account counts, privacy, and expiration.

## Threat model

**Assets:** input log confidentiality, trustworthy interpretation of events, and availability of analysis.  
**Trust boundary:** all JSONL content is untrusted data; code does not execute content, perform outbound requests, or use third-party services.  
**Threats and controls:**

| Threat | Control |
| --- | --- |
| Malformed or oversized records cause failure or memory pressure | Per-row, row-count and byte-count limits; structured validation; controlled error codes |
| Log injection or malicious terminal control strings | Raw input values and payloads never appear in output |
| Log report discloses account or source information | Source and account values are replaced by per-report labels such as `src-1` and `acct-1` |
| Timestamp confusion | Explicit timezone requirement and UTC normalization |
| False certainty / accidental analyst overreaction | Alerts are evidence-based hypotheses and recommend manual verification |

Pseudonymization is not anonymization: event times and counts remain and labels may be re-identifiable through outside knowledge. Labels are deterministic for the same input but are not stable across datasets. Do not publish real logs or reports. Original logs should be protected by their own least-privilege read permissions and authenticated logging transport. This program cannot validate log provenance or detect log tampering, and it does not encrypt stored log files.

## Limitations and next steps

The rules are threshold heuristics. NAT, shared office networks, legitimate password resets, and duplicated log events may trigger false positives. Slow or distributed behaviors can evade these single-source rules. Time ties have no guaranteed causal semantics, duplicate events are not deduplicated, and missing data cannot be reconstructed. Synthetic examples demonstrate rule behavior, not measured real-world accuracy. The project is single-process, not streaming beyond the bounded reader, and has no automatic blocking capability.

Possible extensions include allowlisted internal network ranges with auditable configuration, labeled synthetic evaluation data with precision/recall, and verified log-source integrity.

## Security engineering skills demonstrated

- Python CLI, structured JSON parsing, IP addressing, timestamps and efficient collections.
- Authentication vs. authorization signals, least privilege, CIA tradeoffs, privacy-preserving reports and threat modeling.
- Negative test cases, mitigation-focused technical reporting, reproducible synthetic fixtures and a multi-version GitHub Actions workflow.

Before presenting this project, run the tests, modify a threshold or fixture, and be ready to explain the rolling-window logic and false positives. This is an AI-assisted learning repository; its security behavior and limitations should be reviewed and understood, not represented as deployed production experience.
