import csv
import os
import re
import sqlite3
import sys
from datetime import datetime

# --- Configuration ---
DEFAULT_LOG_FILE = "sample_logs.txt"
DB_FILE = "logwatch.db"
REPORTS_DIR = "reports"
CSV_FILE = os.path.join(REPORTS_DIR, "alerts_report.csv")
HTML_FILE = os.path.join(REPORTS_DIR, "alerts_dashboard.html")

BRUTE_FORCE_THRESHOLD = 5
UNAUTH_PROBE_THRESHOLD = 3


def escape_html(text):
    """Escape special HTML characters so log data renders safely."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def normalize_timestamp(raw_ts):
    """Convert common Windows timestamp formats to ISO-like YYYY-MM-DD HH:MM:SS."""
    text = (raw_ts or "").strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(text, fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return text or "UNKNOWN"


def parse_windows_csv(log_path):
    """Read an exported Windows Event Log CSV into structured event tuples."""
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    user_pattern = re.compile(r"(?:to the user|User)\s+([^\s,()]+)", re.IGNORECASE)

    events = []
    # utf-8-sig automatically strips the UTF-8 BOM often added by PowerShell exports
    with open(log_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            timestamp = normalize_timestamp(row.get("TimeCreated") or row.get("Timestamp"))
            event_id = (row.get("Id") or "").strip()
            level = (row.get("LevelDisplayName") or "Information").strip()
            provider = (row.get("ProviderName") or "WindowsEvent").strip()
            message = (row.get("Message") or "").strip()

            # Extract an IP address from the event message when available
            ip_match = ip_pattern.search(message)
            if ip_match:
                source_ip = ip_match.group(0)
            elif "localhost" in message.lower():
                source_ip = "LocalHost"
            else:
                source_ip = "LOCAL"

            # Extract a username from the message, otherwise default to SYSTEM
            user_match = user_pattern.search(message)
            username = user_match.group(1) if user_match else "SYSTEM"

            event_type = f"{provider} (ID {event_id})" if event_id else provider

            # Map Windows event ID/level into standardized status values
            level_upper = level.upper()
            if event_id == "4625" or "AUDIT FAILURE" in level_upper:
                status = "FAILED"
            elif level_upper in ("ERROR", "CRITICAL"):
                status = "ERROR"
            elif level_upper == "WARNING":
                status = "WARNING"
            elif level_upper == "INFORMATION":
                status = "INFO"
            else:
                status = level_upper or "UNKNOWN"

            events.append((timestamp, source_ip, username, event_type, status))
    return events


def parse_txt_logs(log_path):
    """Read pipe-delimited sample .txt log lines and extract structured fields."""
    pattern = re.compile(
        r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*\|\s*"
        r"IP=([^\s|]+)\s*\|\s*"
        r"USER=([^\s|]+)\s*\|\s*"
        r"EVENT=([^\s|]+)\s*\|\s*"
        r"STATUS=([^\s|]+)$"
    )

    events = []
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            match = pattern.match(line)
            if match:
                timestamp, source_ip, username, event_type, status = match.groups()
                events.append((timestamp, source_ip, username, event_type, status))
    return events


def parse_logs(log_path):
    """Choose the appropriate parser based on the input file extension."""
    if log_path.lower().endswith(".csv"):
        return parse_windows_csv(log_path)
    return parse_txt_logs(log_path)


def store_events(db_path, events):
    """Create the SQLite table and load parsed events cleanly on each run."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT NOT NULL,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )

    # Clear old rows so re-running the script does not double-count events
    cur.execute("DELETE FROM events")
    cur.executemany(
        """
        INSERT INTO events (timestamp, source_ip, username, event_type, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        events,
    )
    conn.commit()
    return conn


def run_detection_rules(conn):
    """Run SQL-based detection rules and return structured alert dictionaries."""
    cur = conn.cursor()
    alerts = []

    # Rule 1: Brute Force Alert (HIGH) — 5 or more failed logins from the same IP
    cur.execute(
        """
        SELECT source_ip, COUNT(*) AS hit_count, MIN(timestamp), MAX(timestamp)
        FROM events
        WHERE status = 'FAILED'
        GROUP BY source_ip
        HAVING COUNT(*) >= ?
        ORDER BY hit_count DESC
        """,
        (BRUTE_FORCE_THRESHOLD,),
    )
    for source_ip, count, first_seen, last_seen in cur.fetchall():
        alerts.append({
            "severity": "HIGH",
            "rule": "Brute Force Alert",
            "source_ip": source_ip,
            "event_count": count,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "remediation": (
                "Temporarily block or rate-limit this IP, review targeted accounts, "
                "enable MFA, and check for any subsequent successful logins."
            ),
        })

    # Rule 2: Unauthorized Access Probe (MEDIUM) — 3 or more 401/403 events from the same IP
    cur.execute(
        """
        SELECT source_ip, COUNT(*) AS hit_count, MIN(timestamp), MAX(timestamp)
        FROM events
        WHERE status IN ('401', '403')
        GROUP BY source_ip
        HAVING COUNT(*) >= ?
        ORDER BY hit_count DESC
        """,
        (UNAUTH_PROBE_THRESHOLD,),
    )
    for source_ip, count, first_seen, last_seen in cur.fetchall():
        alerts.append({
            "severity": "MEDIUM",
            "rule": "Unauthorized Access Probe",
            "source_ip": source_ip,
            "event_count": count,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "remediation": (
                "Review web server access logs for requested endpoints, confirm access "
                "controls are enforced, and block repeat offenders via WAF/firewall."
            ),
        })

    # Sort HIGH severity alerts ahead of MEDIUM
    severity_rank = {"HIGH": 2, "MEDIUM": 1, "LOW": 0}
    alerts.sort(key=lambda a: (severity_rank.get(a["severity"], 0), a["event_count"]), reverse=True)
    return alerts


def export_csv(csv_path, alerts, generated_at):
    """Write detected alerts to a UTF-8 CSV file."""
    columns = [
        "generated_at",
        "severity",
        "rule",
        "source_ip",
        "event_count",
        "first_seen",
        "last_seen",
        "remediation",
    ]
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()

            if alerts:
                for alert in alerts:
                    writer.writerow({"generated_at": generated_at, **alert})
            else:
                writer.writerow({
                    "generated_at": generated_at,
                    "severity": "INFO",
                    "rule": "No active alerts detected",
                    "source_ip": "-",
                    "event_count": 0,
                    "first_seen": "-",
                    "last_seen": "-",
                    "remediation": "Continue routine monitoring.",
                })
    except PermissionError:
        print(f"Warning: Could not overwrite '{csv_path}' (close it if open in another app).")


def generate_html_dashboard(html_path, source_log, total_events, failed_logins, alerts, generated_at):
    """Generate a self-contained HTML dashboard with search and severity filters."""
    active_alerts = len(alerts)
    highest_severity = alerts[0]["severity"] if alerts else "NONE"
    display_log_name = os.path.basename(source_log)

    if alerts:
        rows_html = []
        for alert in alerts:
            sev = alert["severity"]
            badge_class = "badge-high" if sev == "HIGH" else "badge-medium"
            sev_key = sev.lower()
            rows_html.append(
                f"<tr class='alert-row' data-severity='{sev_key}'>"
                f"<td><span class='badge {badge_class}'>{escape_html(sev)}</span></td>"
                f"<td>{escape_html(alert['rule'])}</td>"
                f"<td>{escape_html(alert['source_ip'])}</td>"
                f"<td>{escape_html(alert['event_count'])}</td>"
                f"<td>{escape_html(alert['first_seen'])}</td>"
                f"<td>{escape_html(alert['last_seen'])}</td>"
                f"<td>{escape_html(alert['remediation'])}</td>"
                "</tr>"
            )
        tbody_html = "\n          ".join(rows_html)
    else:
        tbody_html = (
            "<tr><td colspan='7' class='empty-row'>"
            "No alerts triggered for the current log dataset."
            "</td></tr>"
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>LogWatch - Security Alerts Dashboard</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f4f6f9;
      color: #1f2937;
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }}
    .container {{
      max-width: 1120px;
      margin: 0 auto;
      background: #ffffff;
      border-radius: 10px;
      padding: 28px;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.06);
    }}
    header {{
      border-bottom: 2px solid #e5e7eb;
      padding-bottom: 16px;
      margin-bottom: 24px;
    }}
    h1 {{
      margin: 0 0 8px 0;
      font-size: 1.5rem;
      color: #111827;
    }}
    .meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px 24px;
      font-size: 0.9rem;
      color: #4b5563;
    }}
    .meta a {{
      color: #2563eb;
      text-decoration: none;
    }}
    .meta a:hover {{
      text-decoration: underline;
    }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .card {{
      background: #f9fafb;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      padding: 14px 16px;
    }}
    .card-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #6b7280;
      margin-bottom: 6px;
    }}
    .card-value {{
      font-size: 1.25rem;
      font-weight: 700;
      color: #111827;
    }}
    .controls {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 16px;
    }}
    .search-input {{
      flex: 1 1 240px;
      max-width: 380px;
      padding: 8px 12px;
      border: 1px solid #d1d5db;
      border-radius: 6px;
      font-size: 0.9rem;
    }}
    .search-input:focus {{
      outline: none;
      border-color: #2563eb;
      box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.15);
    }}
    .filter-buttons {{
      display: flex;
      gap: 8px;
    }}
    .filter-btn {{
      padding: 7px 12px;
      border: 1px solid #d1d5db;
      border-radius: 6px;
      background: #ffffff;
      color: #374151;
      font-size: 0.84rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .filter-btn:hover {{
      background: #f3f4f6;
    }}
    .filter-btn.active {{
      background: #2563eb;
      border-color: #2563eb;
      color: #ffffff;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid #e5e7eb;
      vertical-align: top;
    }}
    th {{
      background: #f3f4f6;
      font-weight: 600;
      color: #374151;
    }}
    tr:hover td {{
      background: #f9fafb;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
    }}
    .badge-high {{ background: #fee2e2; color: #991b1b; }}
    .badge-medium {{ background: #fef3c7; color: #92400e; }}
    .empty-row, .no-match {{
      text-align: center;
      color: #6b7280;
      padding: 20px;
    }}
    .no-match {{
      display: none;
      border: 1px dashed #d1d5db;
      border-radius: 8px;
      margin-top: 12px;
    }}
    footer {{
      margin-top: 24px;
      padding-top: 14px;
      border-top: 1px solid #e5e7eb;
      font-size: 0.82rem;
      color: #6b7280;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>LogWatch &ndash; Security Monitoring &amp; Log Analyzer</h1>
      <div class="meta">
        <span><strong>Generated:</strong> {escape_html(generated_at)}</span>
        <span><strong>Source Log:</strong> {escape_html(display_log_name)}</span>
        <span><strong>Database:</strong> {escape_html(DB_FILE)}</span>
        <span><strong>CSV Export:</strong> <a href="alerts_report.csv">alerts_report.csv</a></span>
      </div>
    </header>

    <section class="cards">
      <div class="card">
        <div class="card-label">Total Events</div>
        <div class="card-value">{total_events}</div>
      </div>
      <div class="card">
        <div class="card-label">Failed Logins</div>
        <div class="card-value">{failed_logins}</div>
      </div>
      <div class="card">
        <div class="card-label">Active Alerts</div>
        <div class="card-value">{active_alerts}</div>
      </div>
      <div class="card">
        <div class="card-label">Highest Severity</div>
        <div class="card-value">{escape_html(highest_severity)}</div>
      </div>
    </section>

    <section class="controls">
      <input
        type="text"
        id="searchInput"
        class="search-input"
        placeholder="Search alert rule, IP, timestamp, or remediation..."
        oninput="applyFilters()"
      >
      <div class="filter-buttons">
        <button type="button" class="filter-btn active" onclick="setSeverity('all', this)">All</button>
        <button type="button" class="filter-btn" onclick="setSeverity('high', this)">HIGH</button>
        <button type="button" class="filter-btn" onclick="setSeverity('medium', this)">MEDIUM</button>
      </div>
    </section>

    <section>
      <table>
        <thead>
          <tr>
            <th>SEVERITY</th>
            <th>RULE</th>
            <th>SOURCE IP</th>
            <th>COUNT</th>
            <th>FIRST SEEN</th>
            <th>LAST SEEN</th>
            <th>REMEDIATION</th>
          </tr>
        </thead>
        <tbody>
          {tbody_html}
        </tbody>
      </table>
      <div id="noMatchMsg" class="no-match">No alerts match the current search or severity filter.</div>
    </section>

    <footer>
      <strong>Note:</strong> This dashboard analyzes sanitized sample security logs for educational
      and portfolio demonstration purposes. Threshold-based alerts highlight suspicious patterns that
      should be verified by an analyst before taking blocking action.
    </footer>
  </div>
  <script>
    let activeSeverity = "all";

    function setSeverity(severity, btn) {{
      activeSeverity = severity;
      document.querySelectorAll(".filter-btn").forEach(function (el) {{
        el.classList.remove("active");
      }});
      btn.classList.add("active");
      applyFilters();
    }}

    function applyFilters() {{
      const query = document.getElementById("searchInput").value.trim().toLowerCase();
      const rows = document.querySelectorAll("tr.alert-row");
      let visibleCount = 0;

      rows.forEach(function (row) {{
        const rowSev = row.getAttribute("data-severity");
        const matchesSev = activeSeverity === "all" || rowSev === activeSeverity;
        const matchesQuery = query === "" || row.textContent.toLowerCase().includes(query);
        if (matchesSev && matchesQuery) {{
          row.style.display = "";
          visibleCount++;
        }} else {{
          row.style.display = "none";
        }}
      }});

      document.getElementById("noMatchMsg").style.display =
        rows.length > 0 && visibleCount === 0 ? "block" : "none";
    }}
  </script>
</body>
</html>
"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)


def main():
    # --- Step 1: Read optional CLI log path (defaults to sample_logs.txt) ---
    log_file = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_LOG_FILE
    if not os.path.exists(log_file):
        print(f"Error: Log file '{log_file}' was not found.")
        print("Usage: py logwatch.py [path/to/log_file.txt|.csv]")
        return

    # --- Step 2: Parse raw log entries into structured tuples ---
    events = parse_logs(log_file)
    if not events:
        print(f"Warning: No valid log entries were parsed from '{log_file}'.")
        return

    # --- Step 3: Store all parsed events in SQLite ---
    conn = store_events(DB_FILE, events)

    # Query summary counts directly from SQLite
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM events")
    total_events = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM events WHERE status = 'FAILED'")
    failed_logins = cur.fetchone()[0]

    # --- Step 4: Run SQL-based detection rules ---
    alerts = run_detection_rules(conn)
    conn.close()

    # --- Step 5: Export CSV and HTML dashboard reports ---
    os.makedirs(REPORTS_DIR, exist_ok=True)
    generated_at = datetime.now().isoformat(timespec="seconds")
    export_csv(CSV_FILE, alerts, generated_at)
    generate_html_dashboard(HTML_FILE, log_file, total_events, failed_logins, alerts, generated_at)

    # --- Step 6: Print clean terminal summary ---
    print("=" * 72)
    print("LogWatch - Lightweight Security Monitoring & Log Analyzer")
    print("=" * 72)
    print(f"Source Log    : {log_file}")
    print(f"SQLite DB     : {DB_FILE}")
    print(f"Total Events  : {total_events}")
    print(f"Failed Logins : {failed_logins}")
    print(f"Active Alerts : {len(alerts)}")
    print(f"CSV Report    : {CSV_FILE}")
    print(f"HTML Dashboard: {HTML_FILE}")
    print("-" * 72)

    if alerts:
        headers = ("SEVERITY", "RULE", "SOURCE IP", "COUNT", "FIRST SEEN", "LAST SEEN")
        rows = [
            (
                a["severity"],
                a["rule"],
                a["source_ip"],
                str(a["event_count"]),
                a["first_seen"],
                a["last_seen"],
            )
            for a in alerts
        ]
        widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print("  ".join("-" * w for w in widths))
        for row in rows:
            print(fmt.format(*row))
    else:
        print("No alerts triggered.")


if __name__ == "__main__":
    main()
