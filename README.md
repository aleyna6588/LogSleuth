# LogSleuth 🔎

A local, educational security-log analysis dashboard built with Python and Streamlit. It recognizes selected SSH authentication log patterns, summarizes failed and accepted logins, flags repeated failed-login sources for review, and exports CSV/JSON reports.

> **Important:** LogSleuth is a learning prototype, not an intrusion-detection system. A flagged IP is not proof of malicious activity. It does not block addresses or connect to external systems.

## Features

- Analyze a sample log or upload a plain-text `.log` / `.txt` file.
- Count failed and accepted authentication events recognized by supported patterns.
- Group failed attempts by source IP and username.
- Configure a threshold for flagging repeated failures.
- Filter recognized events.
- Download CSV and JSON reports.
- Run automated unit tests.

## Requirements

- Python 3.10+
- pip

## Run locally on macOS

```bash
git clone https://github.com/YOUR_USERNAME/logsleuth-security-analyzer.git
cd logsleuth-security-analyzer

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local URL, usually `http://localhost:8501`, to open in your browser.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Repository structure

```text
logsleuth-security-analyzer/
├── app.py
├── logsleuth/
│   ├── __init__.py
│   ├── analyzer.py
│   └── reporting.py
├── data/
│   └── sample.log
├── tests/
│   └── test_analyzer.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Supported log patterns

The parser currently recognizes common SSH messages containing `Failed password for ... from IPv4` and `Accepted password/publickey for ... from IPv4`. Log formats differ across operating systems and services, so some events will not be recognized.

## Privacy and safe use

- The app processes uploaded log content in the running app and does not intentionally transmit log data to a third-party service.
- Only analyze logs you are authorized to access.
- Do not commit real logs, credentials, tokens, personal data, or sensitive operational details to a public repository.
- The included sample data uses documentation IP ranges and fabricated events.

## Roadmap

- [ ] Add more parsers with fixture-based tests.
- [ ] Add date/time normalization and time-window charts.
- [ ] Add configurable detection rules and severity levels.
- [ ] Add CI to run tests on every push.
- [ ] Measure parser coverage against labeled sample logs.

## Resume description

After you have run and tested it, you can describe it accurately as:

**LogSleuth — Security Log Analysis Dashboard**
- Built a Python and Streamlit dashboard to parse selected SSH authentication log patterns and summarize login events.
- Implemented threshold-based source-IP grouping, event filtering, and CSV/JSON report export.
- Added unit tests for event counts, thresholds, and IPv4 validation.

Only claim features you have personally verified and can explain in an interview.
