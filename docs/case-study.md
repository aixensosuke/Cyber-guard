# CyberGuard-IR: from noisy events to analyst review

CyberGuard-IR is a student prototype for a common security operations problem: a stream of events can contain useful signals, but an analyst still needs to see which ones belong together and what to investigate first. The prototype uses synthetic records and runs on a local machine.

![Illustrative workflow: synthetic records are normalized and scored, related events are grouped and ranked, and a suggested playbook is presented for analyst review.](triage-flow.svg)

*Illustration, not a dashboard screenshot or a record of an actual incident.*

## What the prototype does

- **Normalize and score.** The [pipeline](../Autonomous%20agent/run_pipeline.py) generates synthetic events, maps fields into a common schema, and combines anomaly scores with deviations from a behavioral baseline.
- **Group and prioritize.** The [correlation and ranking code](../Autonomous%20agent/src/correlation/) groups related signals and assigns incident scores so analysts can prioritize review.
- **Present a suggested response.** The [FastAPI dashboard](../Autonomous%20agent/dashboard/server.py) reads local results. Playbooks are suggestions; the [response tools](../Autonomous%20agent/src/orchestration/tools.py) return simulated results and do not change real systems.

## Try it locally

Follow the [setup guide](../Autonomous%20agent/README.md#setup) to create and activate the virtual environment and install requirements. From `Autonomous agent` run:

```sh
python run_pipeline.py
python dashboard/server.py
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The demo can use SQLite when Elasticsearch is unavailable and a template-based playbook when local Ollama is unavailable. To check just the dashboard behavior without running the pipeline or external services:

```sh
python -m pytest -q tests/test_dashboard_smoke.py
```

The [dashboard tests](../Autonomous%20agent/tests/test_dashboard_smoke.py) cover an empty or uninitialized database, fallback when the event count is unavailable, and incident statistics with missing scores.

## What this does not prove

Synthetic data shows how the components fit together. It does not establish detection accuracy on production logs, response effectiveness, or regulatory compliance. No real telemetry is included in this case study, and response actions are simulated.
