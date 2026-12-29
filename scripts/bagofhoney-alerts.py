#!/usr/bin/env python3
"""
BagOfHoney -> ntfy Smart Alert Watcher
Runs every 2 minutes via systemd timer. Zero spam:
1. New unique Malware SHA-256 (high priority)
2. HTTP Honeytoken hits (/.env, /.git/config, /phpinfo.php, ...) (30m cooldown/IP+path)
3. Auth Burst >= 500 events in 15 min from a single IP (6h cooldown/IP)
"""
import json
import os
import subprocess
import time
import urllib.request

NTFY_URL = "http://127.0.0.1:8098/honeypot"
STATE_FILE = "/opt/ntfy/alerts-state.json"

HONEYTOKEN_PATHS = (
    "/.env", "/.env.bak", "/.env.production",
    "/.git/config", "/.git/HEAD",
    "/wp-config.php.bak", "/phpinfo.php", "/xmlrpc.php",
    "/actuator/env",
)


def psql(sql: str):
    out = subprocess.check_output(
        ["docker", "exec", "bagofhoney-db", "psql", "-U", "honey", "-d", "honey", "-At", "-F", "\t", "-c", sql],
        text=True,
        timeout=15,
    )
    return [line.split("\t") for line in out.splitlines() if line]


def push(title: str, body: str, priority: str = "default", tags: str = "honey_pot", click: str = "http://map.edge.internal/"):
    req = urllib.request.Request(
        NTFY_URL,
        data=body.encode("utf-8"),
        headers={
            "Title": title,
            "Priority": priority,
            "Tags": tags,
            "Click": click,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        r.read()


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, STATE_FILE)


def main():
    now = int(time.time())
    state = load_state()

    if not state.get("initialized"):
        mal_rows = psql("SELECT DISTINCT sha256 FROM malware_downloads WHERE sha256 IS NOT NULL AND sha256 <> '';")
        seen_sha = [r[0] for r in mal_rows if r and r[0]]
        max_http = psql("SELECT COALESCE(MAX(id), 0) FROM http_requests;")[0][0]
        state = {
            "initialized": True,
            "seen_sha256": seen_sha,
            "last_http_id": int(max_http),
            "http_cooldowns": {},
            "burst_cooldowns": {},
        }
        save_state(state)
        push(
            "Honeypot-Alerts scharfgeschaltet",
            f"Watcher aktiv (alle 2 Min).\nBaseline: {len(seen_sha)} bekannte Malware-Hashes, HTTP-ID #{max_http}.\nAlarme bei: neuer Malware, Honeytoken-Treffern & Bursts >=500/15m.",
            priority="default",
            tags="shield,white_check_mark",
            click="http://map.edge.internal/",
        )
        print(f"Initialized baseline: {len(seen_sha)} hashes, last_http_id={max_http}")
        return

    seen_sha = set(state.get("seen_sha256", []))
    last_http_id = int(state.get("last_http_id", 0))
    http_cd = {k: v for k, v in state.get("http_cooldowns", {}).items() if now - v < 1800}
    burst_cd = {k: v for k, v in state.get("burst_cooldowns", {}).items() if now - v < 21600}

    mal_rows = psql(
        """
        SELECT DISTINCT ON (sha256)
          sha256, host(src_ip), COALESCE(country, ''),
          COALESCE(file_name, ''), COALESCE(url, ''), COALESCE(file_size, 0)
        FROM malware_downloads
        WHERE sha256 IS NOT NULL AND sha256 <> ''
        ORDER BY sha256, ts DESC;
        """
    )
    for r in mal_rows:
        if len(r) < 6:
            continue
        sha, ip, cc, fname, url, fsize = r[0], r[1], r[2], r[3], r[4], r[5]
        if sha not in seen_sha:
            seen_sha.add(sha)
            push(
                f"Neue Malware gedroppt ({cc})",
                f"IP: {ip} ({cc})\nDatei: {fname or url}\nGroesse: {fsize} B\nSHA256: {sha[:24]}...",
                priority="high",
                tags="biohazard,rotating_light",
                click="http://map.edge.internal/",
            )

    http_rows = psql(
        f"""
        SELECT id, host(src_ip), COALESCE(country, ''), method, path, left(COALESCE(user_agent, ''), 60)
        FROM http_requests
        WHERE id > {last_http_id}
        ORDER BY id ASC
        LIMIT 500;
        """
    )
    hits_by_ip = {}
    for r in http_rows:
        if len(r) < 6:
            continue
        rid = int(r[0])
        if rid > last_http_id:
            last_http_id = rid
        ip, cc, method, path, ua = r[1], r[2], r[3], r[4], r[5]
        if path in HONEYTOKEN_PATHS:
            key = f"{ip}|{path}"
            if key not in http_cd:
                http_cd[key] = now
                hits_by_ip.setdefault((ip, cc, ua), []).append(f"{method} {path}")

    for (ip, cc, ua), reqs in hits_by_ip.items():
        push(
            f"HTTP-Honeytoken Treffer ({cc})",
            "IP: " + ip + " (" + cc + ")\nPfade: " + ", ".join(reqs[:6]) + "\nUA: " + (ua or "-"),
            priority="default",
            tags="honey_pot,eyes",
            click="http://grafana.edge.internal/d/adrvzrv/geomap-honeypot",
        )

    burst_rows = psql(
        """
        SELECT host(src_ip), COALESCE(MAX(country), ''), count(*)
        FROM auth_attempts
        WHERE ts > now() - interval '15 minutes'
        GROUP BY src_ip
        HAVING count(*) >= 500
        ORDER BY count(*) DESC
        LIMIT 5;
        """
    )
    for r in burst_rows:
        if len(r) < 3:
            continue
        ip, cc, cnt = r[0], r[1], int(r[2])
        if ip not in burst_cd:
            burst_cd[ip] = now
            push(
                f"Burst-Alarm: {cnt} Auth-Events/15m",
                f"IP: {ip} ({cc})\nEvents (15 Min): {cnt}\nTipp: Angreifer-Akte auf map.edge.internal pruefen.",
                priority="high",
                tags="fire,warning",
                click="http://map.edge.internal/",
            )

    state["seen_sha256"] = sorted(seen_sha)
    state["last_http_id"] = last_http_id
    state["http_cooldowns"] = http_cd
    state["burst_cooldowns"] = burst_cd
    save_state(state)


if __name__ == "__main__":
    main()
