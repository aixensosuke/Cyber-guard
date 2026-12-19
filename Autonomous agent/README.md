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

## Run the dashboard JavaScript regression test

With Node.js 20+ installed, run `node --test tests/dashboard_stats.test.cjs` from this directory. The test runs the actual dashboard script with fake API responses and no network or browser.

## Project layout

- `src/ingestion/`: event normalization and schema
- `src/detection/`, `src/ueba/`, `src/correlation/`: anomaly scoring, behavior baselines, grouping and ranking
- `src/orchestration/`: playbook generation and simulated response
- `dashboard/`: analyst dashboard and local API
- `tests/`: component and pipeline tests

Use synthetic data only. Generated logs, playbooks and local databases should stay off GitHub. Mock response results are not evidence that any real containment action took place.
