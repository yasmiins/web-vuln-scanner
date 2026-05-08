# web-vuln-scanner

A Python CLI that scans a target web application for common vulnerabilities. The scanner crawls the target, discovers endpoints and forms, and runs each detection module against what it finds.

## Detection modules

- **SQL injection** — error-based and boolean-blind detection across query parameters and forms
- **Stored XSS** — detects unsanitized user-controlled HTML rendered in page responses
- **IDOR** — identifies endpoints that expose resources without ownership or auth checks
- **Auth flaws** — plaintext password storage, missing rate limiting, weak session secrets

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Run

```bash
web-vuln-scanner --url <target>
web-vuln-scanner --url <target> --login-url <login-url> --login-username <username> --login-password <password> -v
```

Authenticated scanning is recommended for full coverage — unauthenticated scans will miss any vulnerability behind a login wall, including stored XSS and IDOR on protected endpoints.

**Testing against [vuln-lab](https://github.com/yasmiins/vuln-lab)**

`vuln-lab` is a deliberately vulnerable Flask blog built as a realistic test target for this scanner. To run a full scan against it:

```bash
# 1. Start vuln-lab
cd ../vuln-lab
python app.py

# 2. Run the scanner in a separate terminal
web-vuln-scanner --url http://localhost:5000 \
  --login-url http://localhost:5000/login \
  --login-username <username> \
  --login-password <password> \
  -v
```

To write results to JSON as well:

```bash
web-vuln-scanner --url http://localhost:5000 \
  --login-url http://localhost:5000/login \
  --login-username <username> \
  --login-password <password> \
  --json scan.json -v
```

## Options

| Flag | Default | Description |
|---|---|---|
| `--url` | required | Target base URL |
| `--login-url` | off | URL of the login form |
| `--login-username` | off | Username to authenticate with |
| `--login-password` | off | Password to authenticate with |
| `--module` | all | Restrict which modules run (e.g. `--module sqli`) |
| `--json PATH` | off | Write JSON report to PATH |
| `--timeout` | 10s | HTTP request timeout |
| `--max-pages` | 20 | Crawler page limit |
| `--test-all-forms` | off | Include login/register forms in form testing |
| `-v` / `--verbose` | off | Debug logging |

## Test

```bash
pytest -q
```