# Network Security Monitoring Dashboard

A local, defensive SOC training lab that turns normalized network and authentication events into a searchable dashboard and review queue. It extends the ideas explored in the [Network Security Log Analyzer](https://github.com/Talhasiddiqui2/network-security-log-analyzer) with a browser interface, persistent review state and an ingestion API.

## What it does

- Imports normalized JSON events, validates IPv4 / IPv6 and timezone-aware timestamps, and deduplicates identical events.
- Visualizes allowed connections, denied connections and failed logins.
- Detects bursts of denied connections and repeated login failures using rolling time windows.
- Allows analysts to filter, search, mark alerts reviewed, and reopen them.
- Persists events and review status in SQLite.

## Architecture

```mermaid
flowchart LR
  A[Sample or authorized JSON logs] --> B[FastAPI validation]
  B --> C[(SQLite event store)]
  C --> D[Rolling-window rules]
  D --> E[Dashboard API]
  C --> E
  E --> F[React SOC dashboard]
  F -->|Review or reopen| G[(SQLite review state)]
  G --> E
```

## Run locally

Python 3.12 and Node.js 22 are recommended.

```bash
python -m venv .venv
# Activate the virtual environment for your operating system
pip install -r requirements.txt
cd frontend
npm ci
npm run build
cd ..
uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and select **Load sample logs**. The included synthetic data produces 103 events, 12 denied connections, seven login failures and two alerts. The IP addresses are from documentation ranges. The sample can be loaded repeatedly without duplicate events.

Alternatively, build the included Dockerfile:
```bash
docker build -t network-soc-lab .
docker run --rm -p 127.0.0.1:8000:8000 -v soc-data:/data network-soc-lab
```

## Input

Import a JSON file containing a top-level events array:
```json
{"events":[{"timestamp":"2026-12-30T09:00:00Z","src_ip":"192.0.2.10","dst_ip":"198.51.100.20","dst_port":443,"protocol":"TCP","action":"DENY"}]}
```

Action values: ALLOW, DENY, LOGIN_FAILURE. A login failure represents a normalized authentication event, not a firewall decision. API docs are available locally at /docs.

| Rule | Threshold | Severity |
| --- | --- | --- |
| Repeated login failures | 5 from the same source within 60 seconds | High |
| Denied connection burst | 10 from the same source within 60 seconds | Medium |

Each rule triggers on a threshold crossing, not every subsequent match. The time window includes exactly 60 seconds. Heuristics may yield false positives; an alert is not proof of an attack. Review status is keyed to the rule, source and triggering timestamp. Inserting historical events may change correlation results.

## Tests

```bash
python -m unittest discover -s tests -v
cd frontend && npm run build
```

GitHub Actions is configured to run the API tests and frontend build.

## Scope and limitations

This is an AI-assisted portfolio learning project, not a production SIEM. It has no live packet capture, probing, automated blocking, authentication, authorization, or multi-tenant isolation. Keep it bound to localhost and only import logs you are authorized to process. The database is limited to 20,000 unique events, with up to 5,000 per import; the browser shows the latest 200 events and 60 populated minutes. Times are UTC. No third-party data or API keys are required. Real deployments would need authentication, rate limits, retention controls, source-specific parsing, audit trails and access controls.

[Portfolio — Talha Siddiqui](https://talhasiddiqui.dev)
