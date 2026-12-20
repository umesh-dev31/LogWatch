# LogWatch – Lightweight Security Monitoring & Log Analyzer

LogWatch is a beginner-friendly, dependency-free Python log analyzer tailored for **Security Analyst** / SOC portfolio projects. It parses authentication and HTTP security logs, stores them in **SQLite**, runs SQL-based detection rules, and generates actionable **CSV** and **interactive HTML** alert reports.

## Architecture

```text
  sample_logs.txt
         |
         v
  +--------------+
  |  Log Parser  |  (Regex extraction via re)
  +--------------+
         |
         v
  +--------------+
  |   SQLite DB  |  (logwatch.db - events table)
  +--------------+
         |
         v
  +------------------+
  | Detection Rules  |  (SQL GROUP BY / HAVING thresholds)
  +------------------+
         |
         +---------------------------+
         |                           |
         v                           v
  reports/alerts_report.csv   reports/alerts_dashboard.html
     (Structured Export)      (Searchable HTML Dashboard)
```

## Detection Rules

| Rule | Severity | Condition | Remediation Summary |
| --- | --- | --- | --- |
| **Brute Force Alert** | `HIGH` | ≥ 5 failed logins (`STATUS=FAILED`) from the same IP | Rate-limit/block IP, review targeted accounts, enforce MFA |
| **Unauthorized Access Probe** | `MEDIUM` | ≥ 3 `401` / `403` events from the same IP | Review accessed endpoints, verify access controls, block repeat offenders |

## Tech Stack

- **Python 3** (standard library only: `re`, `sqlite3`, `csv`, `datetime`, `os`)
- **SQLite** (`sqlite3`) for structured event storage and rule queries
- **HTML / CSS / Vanilla JS** for the self-contained dashboard
- **CSV** (UTF-8) for spreadsheet/SIEM-friendly export

## Usage (Windows PowerShell / CMD)

```powershell
cd C:\Users\uchau\Desktop\LogWatch
py logwatch.py
Start-Process .\reports\alerts_dashboard.html
```

*(Use `py` if `python` points to the Microsoft Store alias on Windows.)*

## Sample Output

```text
========================================================================
LogWatch - Lightweight Security Monitoring & Log Analyzer
========================================================================
Source Log    : sample_logs.txt
SQLite DB     : logwatch.db
Total Events  : 32
Failed Logins : 13
Active Alerts : 3
CSV Report    : reports\alerts_report.csv
HTML Dashboard: reports\alerts_dashboard.html
------------------------------------------------------------------------
SEVERITY  RULE                       SOURCE IP     COUNT  FIRST SEEN           LAST SEEN
--------  -------------------------  ------------  -----  -------------------  -------------------
HIGH      Brute Force Alert          192.168.1.50  7      2026-12-20 09:04:19  2026-12-20 09:04:55
HIGH      Brute Force Alert          10.0.0.42     5      2026-12-20 09:15:10  2026-12-20 09:15:36
MEDIUM    Unauthorized Access Probe  203.0.113.25  4      2026-12-20 09:10:04  2026-12-20 09:10:27
```

## Troubleshooting

- **`python` opens Microsoft Store**: Run `py logwatch.py` instead, or disable the `python.exe` app execution alias in Windows Settings.
- **`Error: Log file 'sample_logs.txt' was not found`**: Make sure you run the command from inside `C:\Users\uchau\Desktop\LogWatch`.
- **`Could not overwrite 'reports\alerts_report.csv'`**: Close the CSV file in Excel/other editors before re-running.
- **Re-running doubles alert counts?**: Prevented automatically — `logwatch.py` clears the `events` table before reloading `sample_logs.txt` on each run.

## Disclaimer

All IP addresses, usernames, and events in `sample_logs.txt` are sanitized synthetic data created strictly for educational and portfolio demonstration purposes.
