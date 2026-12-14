# CyberGuard-IR

A local incident-triage prototype for security analysts. It scores anomalies in synthetic log records, groups related events, and produces playbooks for analyst review. The FastAPI dashboard reads from local storage.

This is a **simulation**, not a production response system. The included response tools return mock results and do not change real hosts, accounts, or networks. The prototype does not establish regulatory compliance.

- [Case study with synthetic workflow diagram](docs/case-study.md)
- [Setup and local demo](Autonomous%20agent/README.md)
- [Pipeline entry point](Autonomous%20agent/run_pipeline.py)
- [Dashboard](Autonomous%20agent/dashboard/server.py)
- [Tests](Autonomous%20agent/tests)
