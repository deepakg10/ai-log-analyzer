# AI Log Analyzer

Upload or paste a log. The app groups the errors, finds unusual moments and suggests what to fix first. It works without any AI service. With a local [Ollama](https://ollama.com) model it also writes a short summary.

![The results page with a chart of errors over time and a list of problems](docs/screenshot.png)

## What it does

- Reads application logs, JSON logs, syslog, and Nginx or Apache access logs. Stack traces stay with their error.
- Recognises 19 known problems, such as a full disk, database outages, timeouts and SQL injection attempts, each with steps to fix it.
- Groups unknown errors that differ only in ids, numbers or quoted text.
- Finds error spikes, gaps in logging and repeated failed logins from one address.
- Filters the results and downloads the report as JSON.

**Stack:** Python, FastAPI, React, TypeScript, Vite

## Set up

You need **Python 3.11 or newer** and **Node.js 22.18 or newer**.

**1. Build the web page** (from the project folder)

```bash
cd frontend
npm ci
npm run build
cd ..
```

**2. Install the server**

macOS and Linux:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Windows (PowerShell):

```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

**3. Start it.** The default settings work as they are.

```bash
uvicorn app.main:app --port 8000 --no-proxy-headers
```

Open http://localhost:8000.

Click **Try a sample log** to see a result right away. The sample is an invented incident, created by `samples/make_sample.py`.

### With Docker instead

Settings in `backend/.env` are used if the file exists.

```bash
docker compose up --build
```

### While changing the code

Run the server with `--reload` in one terminal and `npm run dev` in `frontend` in another. Then open the address that Vite prints. It passes API calls on to port 8000.

## Tests

| Part | Tests | Command |
|---|---|---|
| Server | 97 (98% coverage) | `cd backend`, `pip install -r requirements-dev.txt`, `pytest` |
| Web page | 10 | `cd frontend`, `npm test` |

The server tests fail if coverage drops below 90%. GitHub Actions runs all tests on every push, together with a linter, a security scan (Bandit), checks for known vulnerabilities (pip-audit, npm audit) and a Docker build.

## Settings

Set these in `backend/.env`.

| Name | Default | Meaning |
|---|---|---|
| `MAX_UPLOAD_MB` | `5` | Largest log |
| `MAX_LINES` | `100000` | Lines read from each log |
| `RATE_LIMIT_PER_MINUTE` | `30` | Analyses per minute and address |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the server answers to |
| `OLLAMA_MODEL` | empty | Model for AI summaries. Empty turns them off |
| `OLLAMA_URL` | `http://localhost:11434` | Address of Ollama |
| `OLLAMA_TIMEOUT_SECONDS` | `60` | Longest wait for the model |

To turn on AI summaries, install Ollama, run `ollama pull llama3.2` and set `OLLAMA_MODEL=llama3.2`. With Docker, also set `OLLAMA_URL=http://host.docker.internal:11434`.

## API

| Request | Result |
|---|---|
| `GET /api/health` | Status and upload limit |
| `POST /api/analyze` | Report as JSON. Form fields: `file`, and optionally `use_ai=true` |

```bash
curl --form file=@samples/web-shop.log http://localhost:8000/api/analyze
```

## Security

- Logs are analysed in memory and never saved.
- Common formats of passwords, tokens, keys and email addresses are hidden before anything is shown or sent to the model. This is pattern matching, so unusual formats can slip through.
- Upload size, line length and request rate are limited, and the search patterns are tested against hostile input.
- Log text is always shown as text, never as HTML, and a content security policy blocks foreign scripts.
- The model is told to treat log text as data. Its summary is still only a hint.

**There is no login.** The app is meant for your own computer. Do not make it public without adding a login in front of it.

## Project layout

```
backend/app/
  parser.py     log lines to entries
  rules.py      known problems and fixes
  anomaly.py    spikes, gaps, failed logins
  analyzer.py   combines everything into a report
  redact.py     hides secrets
  llm.py        optional Ollama summary
  security.py   headers, size and rate limits
  main.py       API
frontend/src/   web page and its tests
```

To recognise another problem, add a rule to `rules.py` and an example line to `EXAMPLES` in `tests/test_rules_and_redact.py`.

## Limits

- A 5 MB log made only of errors took about 5 seconds to analyse on a small two-core machine.
- Times without a time zone are read as UTC.
