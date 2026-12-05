# Cloud Honeypot Monitoring Dashboard
*Isolated SSH Threat Observation & Event Analytics*

> **SAFETY NOTICE - local educational lab only.** The honeypot is bound to `127.0.0.1`, uses dummy credentials, and must **never** be exposed to the internet (no router port forwarding, no public cloud deployment). Docker reduces risk but does **not** guarantee complete isolation.

## 1. Overview
A small Security-Operations-Center-style dashboard. A Cowrie SSH honeypot (in Docker) records connection attempts, logins and shell commands as JSON logs. A Python service parses the logs into SQLite, and a Streamlit dashboard shows metrics, charts, search, alerts and exportable reports.

## 2. Problem statement
Security teams need to see what attackers try against exposed SSH services, but raw honeypot logs are hard to read. This project turns those logs into searchable, visual information in a safe, local lab.

## 3. Objectives
- Run an SSH honeypot in an isolated, localhost-only container.
- Ingest its JSON logs reliably (no crashes, no duplicates, no passwords stored).
- Store normalized events in SQLite.
- Visualize and search events, raise simple rule-based alerts, and export reports.

## 4. Architecture
```mermaid
flowchart TD
    A[Lab test client<br/>backend/test_generator.py] -->|SSH to 127.0.0.1:2222<br/>dummy creds, harmless commands| B[Cowrie honeypot<br/>Docker container]
    B -->|writes| C[(data/cowrie-logs/cowrie.json)]
    C -->|reads new lines| D[Ingestion service<br/>parser.py + ingestion.py]
    S[Simulation mode<br/>origin = simulation] -->|same parser| D
    D -->|parameterized INSERT, duplicates ignored| E[(SQLite<br/>data/honeypot.db)]
    E --> F[Analytics + Alerts<br/>pandas]
    F --> G[Streamlit dashboard<br/>app.py + dashboard/*]
    G --> H[CSV / TXT / PDF reports]
```

## 5. Technology stack
Cowrie (honeypot), Docker and Docker Compose, Python 3.10+, SQLite, Streamlit, Pandas, Plotly, Paramiko (SSH test client), ReportLab (PDF), pytest.

## 6. Project structure
```
CloudHoneypotDashboard/
├── app.py                 # Streamlit entry point (sidebar, status, filters, page routing)
├── docker-compose.yml     # Cowrie, localhost-only, restricted
├── requirements.txt  .env.example  .gitignore
├── honeypot/              # cowrie.cfg, userdb.txt (lab login rules)
├── backend/
│   ├── config.py          # paths/ports (lab host is a constant)
│   ├── database.py        # schema + parameterized SQL
│   ├── parser.py          # one JSON line -> safe event dict
│   ├── ingestion.py       # reads log, de-duplicates, stores
│   ├── analytics.py       # pandas metrics/filters
│   ├── alerts.py          # heuristic rules
│   ├── reports.py         # CSV / TXT / PDF builders
│   ├── status.py          # sidebar system status
│   └── test_generator.py  # live (local SSH) + simulation modes
├── dashboard/             # one file per page + theme.py
├── data/                  # SQLite DB and Cowrie logs (created at run time)
└── tests/                 # pytest suite (28 tests)
```

## 7. How each component works (beginner explanation)
- **Cowrie** pretends to be a vulnerable SSH server. Anyone who connects sees a fake shell; nothing real is executed. It writes every action to `cowrie.json`, one JSON object per line.
- **Docker Compose** starts Cowrie from a ready-made image with one command, publishes port 2222 on `127.0.0.1` only, and mounts just two config files and the log folder.
- **parser.py** turns one log line into a clean record: normalized UTC timestamp, category, IP, username, session, sanitized command. It never copies the password field.
- **ingestion.py** remembers how far into the log it has read (a byte offset), parses new lines and inserts them. Every event also has a unique hash, so even a re-read cannot create duplicates. Bad lines are counted and skipped.
- **database.py** creates the SQLite file and tables on first start and runs only parameterized SQL (`?` placeholders), which prevents SQL injection.
- **analytics.py / alerts.py** load events into pandas and compute every number shown. Alerts are recomputed from stored events each time.
- **Streamlit pages** draw charts from those DataFrames. Nothing on screen is hard-coded.
- **test_generator.py** creates activity. *Live* mode makes real SSH sessions to your local Cowrie. *Simulation* mode inserts clearly labelled sample events.

## 8. Database schema
Table **events**

| Column | Meaning |
|---|---|
| `id` | Primary key (auto-increment) |
| `event_hash` | SHA-256 of the raw line, `UNIQUE` - the duplicate guard |
| `timestamp` | UTC `YYYY-MM-DD HH:MM:SS` |
| `event_type` | e.g. `cowrie.login.failed` |
| `category` | Connection, Authentication, Command, Session, Client Info, File Activity, Other |
| `src_ip`, `username`, `session_id` | From the log, may be NULL |
| `login_status` | `success`, `failure` or NULL |
| `command`, `command_label` | Sanitized command text + harmless label (text only) |
| `details` | Short generated description |
| `origin` | `cowrie` (real log) or `simulation` |
| `ingested_at` | When the row was stored |

Table **ingest_state** (key/value): `offset` (bytes of log processed), `last_run`, `last_insert`, `last_status`.

A separate `alerts` table is intentionally **not** used: alerts are cheap to derive, so they are always computed from `events` and never go stale.

## 9. Installation (Windows 11, PowerShell)
**1. Python** - install 3.10+ from python.org (tick *Add python.exe to PATH*), then verify:
```powershell
python --version        # prints the Python version
```
**2. VS Code** - install from code.visualstudio.com, add the *Python* extension, then `File > Open Folder...` and choose `CloudHoneypotDashboard`. Open a terminal with `Ctrl+backtick`.

**3. Docker Desktop** - install from docker.com (enable WSL 2 when asked), restart, start Docker Desktop and wait until it says *Running*:
```powershell
docker --version
docker compose version
```
**4. Virtual environment and dependencies**
```powershell
python -m venv .venv                         # create an isolated Python environment
.\.venv\Scripts\Activate.ps1                 # activate it (prompt shows (.venv))
python -m pip install -r requirements.txt    # install the libraries
```
If activation is blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then retry.

## 10. How to run (three terminals)
**Terminal 1 - honeypot**
```powershell
docker compose up -d          # start Cowrie in the background (first run downloads the image)
docker compose ps             # State should be "running"
docker compose logs --tail 20 cowrie
Test-NetConnection 127.0.0.1 -Port 2222      # TcpTestSucceeded : True
```
**Terminal 2 - ingestion service** (venv activated)
```powershell
python -m backend.ingestion
```
**Terminal 3 - dashboard** (venv activated)
```powershell
streamlit run app.py          # opens http://127.0.0.1:8501
```
The sidebar also has an **Ingest now** button, so the dashboard works even if Terminal 2 is not running.

## 11. Generating lab events
- **From the dashboard:** sidebar > *Lab controls* > **Generate live test activity (Cowrie)**, or **Insert simulated sample events**.
- **From a terminal:**
```powershell
python -m backend.test_generator live --sessions 3        # real SSH sessions to 127.0.0.1 only
python -m backend.test_generator simulate --sessions 25   # simulated events, no network
```
Safety limits: the target host is hard-coded to `127.0.0.1` (there is no option to change it); max 20 live sessions per run with at least 0.5 s between sessions; only dummy usernames/passwords and a fixed allow-list of harmless commands. Simulated events use reserved documentation IPs (192.0.2.x, 198.51.100.x, 203.0.113.x) and carry `origin = simulation`.

Then confirm: the *Last event* and *Database* rows in the sidebar update, the Overview metrics change, and **Alerts** shows entries (the simulation includes one noisy source, `203.0.113.50`, to trigger the rules).

## 12. Stopping
Press `Ctrl+C` in the ingestion and Streamlit terminals, then:
```powershell
docker compose down           # stop and remove the container (logs and DB stay in data/)
```

## 13. Testing
```powershell
python -m pytest -q
```
Covers parsing (malformed/missing fields, password never stored, command sanitizing), ingestion (no duplicates, restart, partial lines, rotation), analytics, alerts, reports, generator safety rules, and a headless run of every dashboard page via Streamlit's `AppTest`.

### What was verified and what was not
| Verified in the build environment | **Not** verified (needs your laptop) |
|---|---|
| All 28 pytest tests pass | Starting the Cowrie container (`docker compose up`) - Docker was not available |
| Streamlit server starts; every page renders with empty and populated DB | Live SSH test (Paramiko to Cowrie) and the real log format of your Cowrie version |
| Ingestion CLI on a hand-written Cowrie-format log (dedupe, malformed lines) | Windows-specific behaviour (bind-mount permissions, PowerShell activation) |
| | Visual appearance in a real browser (screenshots) |

## 14. Screenshots (add your own)
| Page | Screenshot |
|---|---|
| Overview | `docs/screenshots/overview.png` *(placeholder)* |
| Activity Timeline | *(placeholder)* |
| Source Analysis | *(placeholder)* |
| Alerts | *(placeholder)* |
| Event Explorer | *(placeholder)* |
| Reports | *(placeholder)* |

## 15. Safety and isolation details
- Port published as `127.0.0.1:2222` only; no other ports; no router forwarding or public deployment.
- Container: `cap_drop: ALL`, `no-new-privileges`, PID/memory/CPU limits, no Docker socket, no home or system folders mounted (only `./data/cowrie-logs` and two read-only config files).
- Cowrie emulates a shell; it does not run attacker commands on the host. Commands in the database are plain text and are never executed.
- Passwords are never written to SQLite. **Note:** Cowrie itself writes whatever password it receives into `data/cowrie-logs/cowrie.json`. In this lab only the generator's dummy passwords appear; delete the log after demos if you wish.
- IPs are never geolocated or sent to external services.
- CSV exports prefix cells starting with `= + - @` to block spreadsheet formula injection.
- Docker is a barrier, not a guarantee: container escapes are rare but possible. Keep Docker Desktop updated.

## 16. Limitations
- Student prototype, not production monitoring; heuristic alerts are not professional threat detection.
- The whole table is loaded into pandas on refresh: fine for tens of thousands of events, not millions.
- Only the current `cowrie.json` is read (rotated files are not).
- Auto-refresh is a simple timed reload, not a push stream.
- Cowrie's log fields vary by version; unknown event types are stored under category *Other*.
- Command events in Cowrie logs carry the session ID but not the username, so the username columns reflect login events only.

## 17. Future enhancements
Rotated-log support, dashboard login, MITRE ATT&CK tagging, Telnet honeypot, e-mail alerts, PostgreSQL, session replay from Cowrie TTY logs.

## 18. Troubleshooting
| Symptom | Fix |
|---|---|
| `docker: command not found` / cannot connect to daemon | Start Docker Desktop and wait for *Running*; reopen PowerShell |
| `port is already allocated` | Copy `.env.example` to `.env`, set `COWRIE_PORT=2223`, then `docker compose up -d` |
| Container exits or log folder stays empty | `docker compose logs cowrie`; check that `data/cowrie-logs` exists and Docker Desktop can share the drive |
| Permission denied writing logs | `docker compose down`, clear `data/cowrie-logs`, `docker compose up -d`; keep the project on a normal local drive |
| Sidebar says Cowrie *Not reachable* | `docker compose ps`; run `docker compose up -d`; wait about 10 seconds |
| Live test says nothing is listening | Same as above |
| Live test reports a few session errors | Can happen if Cowrie closes a session early; run it again |
| Dashboard empty after live test | Click **Ingest now** or start `python -m backend.ingestion`; check `data/cowrie-logs/cowrie.json` exists |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `ModuleNotFoundError` | Activate the venv, run `python -m pip install -r requirements.txt`, and run commands from the project folder |
| `database is locked` | Rare; wait a moment and retry (WAL mode is on) |
| Want a clean start | Dashboard > *Danger zone* (type DELETE), or stop everything and delete `data/honeypot.db*` |

## 19. Demonstrating to faculty (about 10 minutes)
1. Show the architecture diagram and safety notice; point at the localhost-only port binding in `docker-compose.yml`.
2. `docker compose up -d`, then `Test-NetConnection 127.0.0.1 -Port 2222`.
3. Start ingestion and the dashboard; show the empty state (no fake numbers).
4. Click **Generate live test activity**, then **Ingest now**; watch metrics and charts update.
5. Click **Insert simulated sample events** and use the *Origin* filter to separate real from simulated.
6. Open Alerts (explain the rules and thresholds), Event Explorer (search/filter), Command Analysis.
7. Export a CSV and the PDF summary from Reports.
8. Run `python -m pytest -q` and open `parser.py` to explain why passwords are never stored.
