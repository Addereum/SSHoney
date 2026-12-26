#!/usr/bin/env python3
import argparse
import csv
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

try:
    import psycopg2
    from psycopg2.extras import DictCursor
except ImportError:
    psycopg2 = None

DB_CONFIG = {
    "host": os.environ.get("HONEY_DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("HONEY_DB_PORT", 5432)),
    "database": os.environ.get("HONEY_DB_NAME", "honey"),
    "user": os.environ.get("HONEY_DB_USER", "honey"),
    "password": os.environ.get("HONEY_DB_PASS", "honey"),
}

HONEYTOKEN_PATHS = (
    "/.env", "/.env.bak", "/.env.production",
    "/.git/config", "/.git/HEAD",
    "/wp-config.php.bak", "/phpinfo.php", "/xmlrpc.php",
    "/actuator/env",
)


def parse_interval(interval_str: str) -> str:
    match = re.match(r"^(\d+)([mhd])$", interval_str.lower().strip())
    if not match:
        raise ValueError("Invalid interval format. Use 'm', 'h', or 'd' (e.g. '20m', '12h', '1d').")
    value, unit = int(match.group(1)), match.group(2)
    units = {"m": "minutes", "h": "hours", "d": "days"}
    return f"{value} {units[unit]}"


def query_rows(sql: str, params=()):
    """Run SQL via psycopg2 if installed, otherwise via psql/docker exec fallback."""
    if psycopg2 is not None:
        conn = psycopg2.connect(**DB_CONFIG)
        try:
            cur = conn.cursor(cursor_factory=DictCursor)
            cur.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    # Fallback: render safe params (only interval string & int limit) and run via psql or docker exec
    rendered = sql
    for p in params:
        if isinstance(p, int):
            rendered = rendered.replace("%s", str(p), 1)
        else:
            safe = str(p).replace("'", "''")
            rendered = rendered.replace("%s", f"'{safe}'", 1)

    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({rendered}) t;"
    docker_container = os.environ.get("BAGOFHONEY_DB_CONTAINER", "bagofhoney-db")
    if os.environ.get("USE_DOCKER_EXEC", "0") == "1" or not _has_cmd("psql"):
        cmd = [
            "docker", "exec", docker_container,
            "psql", "-U", DB_CONFIG["user"], "-d", DB_CONFIG["database"], "-At", "-c", wrapped,
        ]
        out = subprocess.check_output(cmd, text=True)
    else:
        env = {**os.environ, "PGPASSWORD": DB_CONFIG["password"], "PGCONNECT_TIMEOUT": "5"}
        cmd = [
            "psql", "-h", DB_CONFIG["host"], "-p", str(DB_CONFIG["port"]),
            "-U", DB_CONFIG["user"], "-d", DB_CONFIG["database"], "-At", "-c", wrapped,
        ]
        out = subprocess.check_output(cmd, text=True, env=env)
    return json.loads(out.strip() or "[]")


def _has_cmd(name: str) -> bool:
    from shutil import which
    return which(name) is not None


def get_recent_attacks(interval_sql: str, limit: int, min_attempts: int):
    print(f"[*] Fetching attacks from the last {interval_sql} from database...")
    sql = """
        WITH auth AS (
            SELECT
                host(src_ip) AS src_ip,
                COUNT(*) AS attempt_count,
                string_agg(DISTINCT username, ', ') AS usernames,
                string_agg(DISTINCT protocol, ', ') AS protocols,
                MAX(country) AS country,
                MAX(ts) AS last_attempt,
                MIN(ts) AS first_attempt
            FROM auth_attempts
            WHERE ts > NOW() - %s::interval
            GROUP BY src_ip
            HAVING COUNT(*) >= %s
        ),
        mal AS (
            SELECT host(src_ip) AS src_ip, COUNT(*) AS mal_count
            FROM malware_downloads
            WHERE ts > NOW() - %s::interval
            GROUP BY src_ip
        ),
        httphits AS (
            SELECT host(src_ip) AS src_ip, COUNT(*) AS http_token_count
            FROM http_requests
            WHERE ts > NOW() - %s::interval
              AND path IN ('/.env','/.env.bak','/.env.production','/.git/config','/.git/HEAD','/wp-config.php.bak','/phpinfo.php','/xmlrpc.php','/actuator/env')
            GROUP BY src_ip
        )
        SELECT
            a.src_ip,
            a.attempt_count,
            a.usernames,
            a.protocols,
            a.country,
            to_char(a.last_attempt AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_attempt_iso,
            EXTRACT(EPOCH FROM (a.last_attempt - a.first_attempt)) / 86400.0 AS duration_days,
            COALESCE(m.mal_count, 0) AS mal_count,
            COALESCE(h.http_token_count, 0) AS http_token_count
        FROM auth a
        LEFT JOIN mal m ON m.src_ip = a.src_ip
        LEFT JOIN httphits h ON h.src_ip = a.src_ip
        ORDER BY a.last_attempt DESC
        LIMIT %s
    """
    return query_rows(sql, (interval_sql, min_attempts, interval_sql, interval_sql, limit))


def upload_bulk_csv(csv_path: str, api_key: str) -> dict:
    boundary = f"----BagOfHoneyBoundary{uuid.uuid4().hex}"
    with open(csv_path, "rb") as f:
        csv_bytes = f.read()

    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="csv"; filename="{os.path.basename(csv_path)}"\r\n'
        f"Content-Type: text/csv\r\n\r\n"
    ).encode("utf-8") + csv_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        "https://api.abuseipdb.com/api/v2/bulk-report",
        data=body,
        headers={
            "Key": api_key,
            "Accept": "application/json",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "BagOfHoney-AbuseIPDB-Exporter/2.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"AbuseIPDB HTTP {e.code}: {err_body}") from e


def main():
    parser = argparse.ArgumentParser(description="Generate (and optionally upload) AbuseIPDB Bulk Report CSV")
    parser.add_argument("-i", "--interval", default="1d", help="Timeframe, e.g. '20m', '12h', '1d' (default: 1d)")
    parser.add_argument("-l", "--limit", type=int, default=9999, help="Max IPs to include (default: 9999)")
    parser.add_argument("-m", "--min-attempts", type=int, default=1, help="Min failed auth attempts per IP (default: 1)")
    parser.add_argument("-o", "--outfile", default="abuseipdb_bulk_report.csv", help="Output CSV filename")
    parser.add_argument("--db-host", default=os.environ.get("HONEY_DB_HOST", "127.0.0.1"), help="Database Host")
    parser.add_argument("--db-port", type=int, default=int(os.environ.get("HONEY_DB_PORT", 5436)), help="Database Port")
    parser.add_argument("--upload", action="store_true", help="Directly upload CSV to AbuseIPDB API (/api/v2/bulk-report)")
    args = parser.parse_args()

    DB_CONFIG["host"] = args.db_host
    DB_CONFIG["port"] = args.db_port
    limit = min(args.limit, 9999)

    try:
        interval_sql = parse_interval(args.interval)
    except ValueError as e:
        print(f"[-] {e}", file=sys.stderr)
        sys.exit(2)

    try:
        data = get_recent_attacks(interval_sql, limit, args.min_attempts)
    except Exception as e:
        print(f"[-] Database Error: {e}", file=sys.stderr)
        sys.exit(1)

    if not data:
        print("[-] No attacks found in the specified timeframe.")
        return

    fieldnames = ["IP", "Categories", "ReportDate", "Comment"]
    print(f"[*] Formatting {len(data)} records for AbuseIPDB CSV...")

    with open(args.outfile, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()

        for row in data:
            duration_days = float(row.get("duration_days") or 0.0)
            attack_iso = row.get("last_attempt_iso") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            raw_usernames = row.get("usernames") or "Unknown"
            clean_usernames = re.sub(r"[\x00-\x1F\x7F]", "", raw_usernames)
            if len(clean_usernames) > 150:
                clean_usernames = clean_usernames[:147] + "..."

            protocols = row.get("protocols") or "Unknown"
            country_info = f" ({row['country']})" if row.get("country") else ""
            mal_count = int(row.get("mal_count") or 0)
            http_count = int(row.get("http_token_count") or 0)

            extras = []
            if mal_count > 0:
                extras.append(f"{mal_count} malware drop(s)")
            if http_count > 0:
                extras.append(f"{http_count} HTTP honeytoken hit(s)")
            extra_txt = f" Additional activity: {', '.join(extras)}." if extras else ""

            comment = (
                f"[{protocols}] BagOfHoney honeypot detected {row['attempt_count']} failed login attempts "
                f"from {row['src_ip']}{country_info} over {duration_days:.1f} days.{extra_txt} "
                f"Tried usernames: {clean_usernames}."
            )
            if len(comment) > 1024:
                comment = comment[:1021] + "..."

            cats = ["18"]  # 18 = Brute-Force
            if "SSH" in protocols.upper():
                cats.append("22")  # 22 = SSH
            if mal_count > 0:
                cats.append("15")  # 15 = Hacking
            if http_count > 0:
                cats.append("21")  # 21 = Web App Attack

            writer.writerow({
                "IP": row["src_ip"],
                "Categories": ",".join(cats),
                "ReportDate": attack_iso,
                "Comment": comment,
            })

    print(f"[+] Successfully generated CSV: {args.outfile} ({len(data)} IPs)")

    if args.upload:
        api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
        if not api_key or api_key.startswith("HIER_"):
            print("[-] ABUSEIPDB_API_KEY not set (or still placeholder).", file=sys.stderr)
            sys.exit(2)
        print("[*] Uploading CSV to AbuseIPDB Bulk-Report API...")
        res = upload_bulk_csv(args.outfile, api_key)
        saved = (res.get("data") or {}).get("savedReports", "?")
        invalid = (res.get("data") or {}).get("invalidReports") or []
        print(f"[+] AbuseIPDB upload complete: savedReports={saved}, invalidReports={len(invalid)}")


if __name__ == "__main__":
    main()
