# CyberGuard-IR · Local demo

The pipeline normalizes synthetic security logs, detects anomalies, compares behavior against a baseline, correlates related signals, ranks incidents, and writes playbooks for analyst review.

## Setup

From the repository root:

```sh
cd "Autonomous agent"
python -m venv .venv
```

Activate the virtual environment, then run:

```sh
python -m pip install -r requirements.txt
python run_pipeline.py
python -m pytest -q
```

The demo uses synthetic inputs and generates local output. SQLite is the fallback when Elasticsearch is unavailable. Local Ollama is optional; a template-based fallback is included. Installing dependencies or downloading optional models and images can require an internet connection.

## Open the dashboard locally

From the same project directory and virtual environment:

```sh
python dashboard/server.py
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The dashboard listens only on your own computer and can open before the demo has generated any incidents. Run the synthetic pipeline first if you want to see demo results.

Missing or invalid CFR measurements are displayed as unscored, not low severity. The local stats API returns a null average when no valid CFR scores exist; an actual score of zero is still displayed as 0.00.

When browser libraries cannot load, incident evidence and numeric score cards remain visible, and the playbook is shown as plain text instead of formatted Markdown. The radar chart is optional.

## Run the dashboard JavaScript regression tests

With Node.js 20+ installed, run `node --test tests/dashboard_*.test.cjs` from this directory. The tests run the actual dashboard script with fake API responses, including incident selection without CDN libraries.

## Project layout

- `src/ingestion/`: event normalization and schema
- `src/detection/`, `src/ueba/`, `src/correlation/`: anomaly scoring, behavior baselines, grouping and ranking
- `src/orchestration/`: playbook generation and simulated response
- `dashboard/`: analyst dashboard and local API
- `tests/`: component and pipeline tests

Use synthetic data only. Generated logs, playbooks and local databases should stay off GitHub. Mock response results are not evidence that any real containment action took place.
