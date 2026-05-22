#!/usr/bin/env python3
import psycopg2
from psycopg2.extras import DictCursor
import csv
import argparse
from datetime import datetime, timezone
import os
import re

# DB Connection (Du kannst diese per Argument überschreiben)
DB_CONFIG = {
    'host': os.environ.get('HONEY_DB_HOST', '127.0.0.1'),
    'port': int(os.environ.get('HONEY_DB_PORT', 5432)),
    'database': os.environ.get('HONEY_DB_NAME', 'honey'),
    'user': os.environ.get('HONEY_DB_USER', 'honey'),
    'password': os.environ.get('HONEY_DB_PASS', 'honey')
}

def get_recent_attacks(interval_sql, limit):
    print(f"[*] Fetching attacks from the last {interval_sql} from database...")
    conn = psycopg2.connect(**DB_CONFIG)
    cur = conn.cursor(cursor_factory=DictCursor)
    
    # Neu: Wir lesen auch das 'protocol' und das 'country' aus!
    query = """
        SELECT 
            src_ip,
            COUNT(*) as attempt_count,
            string_agg(DISTINCT username, ', ') as usernames,
            string_agg(DISTINCT protocol, ', ') as protocols,
            MAX(country) as country,
            MAX(ts) as last_attempt,
            MIN(ts) as first_attempt
        FROM auth_attempts 
        WHERE ts > NOW() - %s::interval
        GROUP BY src_ip
        ORDER BY MAX(ts) DESC
        LIMIT %s
    """
    cur.execute(query, (interval_sql, limit))
    return cur.fetchall()

def parse_interval(interval_str):
    match = re.match(r'^(\d+)([mhd])$', interval_str.lower().strip())
    if not match:
        raise ValueError("Invalid interval format. Use 'm' for minutes, 'h' for hours, 'd' for days. Example: '20m', '12h', '3d'.")
    value = int(match.group(1))
    unit = match.group(2)
    if unit == 'm':
        return f"{value} minutes"
    elif unit == 'h':
        return f"{value} hours"
    elif unit == 'd':
        return f"{value} days"

def main():
    parser = argparse.ArgumentParser(description="Generate AbuseIPDB Bulk Report CSV")
    parser.add_argument('-i', '--interval', default='1d', help="Timeframe to look back, e.g., '20m', '2h', '3d'. Default: 1d")
    parser.add_argument('-l', '--limit', type=int, default=10000, help="Max number of IPs to include (default: 10000)")
    parser.add_argument('-o', '--outfile', default='abuseipdb_bulk_report.csv', help="Output CSV filename")
    parser.add_argument('-t', '--timezone', default='Europe/Berlin', help="Timezone (default: Europe/Berlin)")
    
    # Add DB overrides
    parser.add_argument('--db-host', default='127.0.0.1', help="Database Host")
    parser.add_argument('--db-port', type=int, default=5436, help="Database Port")
    
    args = parser.parse_args()
    
    DB_CONFIG['host'] = args.db_host
    DB_CONFIG['port'] = args.db_port
    
    if args.limit > 9999:
        args.limit = 9999

    try:
        interval_sql = parse_interval(args.interval)
    except ValueError as e:
        print(f"[-] {e}")
        return

    try:
        data = get_recent_attacks(interval_sql, args.limit)
    except Exception as e:
        print(f"[-] Database Error: {e}")
        return
        
    if not data:
        print("[-] No attacks found in the specified timeframe.")
        return

    fieldnames = ['IP', 'Categories', 'ReportDate', 'Comment']
    
    print(f"[*] Formatting {len(data)} records for AbuseIPDB CSV...")
    
    with open(args.outfile, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        
        for row in data:
            duration = row['last_attempt'] - row['first_attempt']
            duration_days = duration.total_seconds() / 86400
            
            attack_datetime = row['last_attempt']
            if attack_datetime.tzinfo is None:
                attack_datetime = attack_datetime.replace(tzinfo=timezone.utc)
                
            attack_datetime_iso = attack_datetime.isoformat()
            
            # Clean control characters (like Backspace \b) from usernames
            raw_usernames = row['usernames'] if row['usernames'] else "Unknown"
            clean_usernames = re.sub(r'[\x00-\x1F\x7F]', '', raw_usernames)
            
            if len(clean_usernames) > 150:
                clean_usernames = clean_usernames[:147] + "..."
                
            protocols = row['protocols'] if row['protocols'] else "Unknown"
            country_info = f" ({row['country']})" if row['country'] else ""
            
            comment = f"[{protocols}] Honeypot detected {row['attempt_count']} failed login attempts from {row['src_ip']}{country_info} over {duration_days:.1f} days. Tried usernames: {clean_usernames}."
            
            if len(comment) > 1024:
                comment = comment[:1021] + "..."
                
            # Categories: 18 = Brute-Force
            categories = "18"
            if protocols and "SSH" in protocols:
                categories += ",22" # 22 = SSH
                
            writer.writerow({
                'IP': row['src_ip'],
                'Categories': categories,
                'ReportDate': attack_datetime_iso,
                'Comment': comment
            })

    print(f"[+] Successfully generated CSV: {args.outfile}")
    print(f"    Total records: {len(data)}")
    print(f"    Ready to upload to AbuseIPDB!")
    
if __name__ == '__main__':
    main()
