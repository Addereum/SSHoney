#!/usr/bin/env python3
"""Collect BagOfHoney alerts and publish one ntfy digest per 30-minute window."""
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request

NTFY_URL = "http://127.0.0.1:8098/honeypot"
NTFY_COMMAND_URL = os.environ.get("NTFY_COMMAND_URL", "").rstrip("/")
STATE_FILE = "/opt/ntfy/alerts-state.json"

HONEYTOKEN_PATHS = (
    "/.env", "/.env.bak", "/.env.production",
    "/.git/config", "/.git/HEAD",
    "/wp-config.php.bak", "/phpinfo.php", "/xmlrpc.php",
    "/actuator/env",
)
DIGEST_INTERVAL = 1800
MAX_SAMPLES_PER_CATEGORY = 4


def empty_digest():
    return {
        "malware": {"count": 0, "samples": []},
        "http": {"count": 0, "samples": []},
        "bursts": {"count": 0, "samples": []},
    }


def single_line(value, limit=140):
    value = " ".join(str(value or "-").split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


def add_digest_event(digest, category, sample):
    bucket = digest.setdefault(category, {"count": 0, "samples": []})
    bucket["count"] = int(bucket.get("count", 0)) + 1
    samples = bucket.setdefault("samples", [])
    if len(samples) < MAX_SAMPLES_PER_CATEGORY:
        samples.append(single_line(sample))


def digest_count(digest):
    return sum(int(bucket.get("count", 0)) for bucket in digest.values())


def format_digest(digest):
    labels = {
        "malware": "Neue Malware",
        "http": "HTTP-Honeytoken-Treffer",
        "bursts": "Authentifizierungs-Bursts",
    }
    total = digest_count(digest)
    lines = [f"{total} neue Ereignisse im letzten Sammelzeitraum."]
    for category, label in labels.items():
        bucket = digest.get(category, {})
        count = int(bucket.get("count", 0))
        if not count:
            continue
        lines.append(f"{label}: {count}")
        for sample in bucket.get("samples", []):
            lines.append(f"  • {sample}")
        omitted = count - len(bucket.get("samples", []))
        if omitted > 0:
            lines.append(f"  • plus {omitted} weitere")
    return "\n".join(lines)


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


def poll_topic_messages(topic_url, last_id):
    if not topic_url:
        return [], last_id
    params = {"poll": "1", "since": last_id or "latest"}
    req = urllib.request.Request(
        topic_url.rstrip("/") + "/json?" + urllib.parse.urlencode(params),
        headers={"Accept": "application/x-ndjson"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            lines = response.read(1024 * 1024).decode("utf-8").splitlines()
    except Exception:
        # A command-channel outage must not suppress the regular alert scan.
        print("Command topic temporarily unavailable")
        return [], last_id

    messages = []
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event") != "message":
            continue
        messages.append((event.get("id"), event.get("message", "")))
    return messages, last_id


def poll_commands(last_id):
    return poll_topic_messages(NTFY_COMMAND_URL, last_id)


def status_text(state):
    last_scan = state.get("last_scan_at")
    last_scan_text = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(last_scan)) if last_scan else "noch kein erfolgreicher Scan"
    pending = state.get("pending_digest") or empty_digest()
    return (
        "BagOfHoney-Status\n"
        f"Benachrichtigungen: {'AN' if state.get('notifications_enabled', True) else 'AUS'}\n"
        f"Sammelzusammenfassung: {'AN' if state.get('digest_enabled', True) else 'AUS'}\n"
        f"Wartende Ereignisse: {digest_count(pending)}\n"
        f"Letzter erfolgreicher Scan: {last_scan_text}"
    )


def handle_command(command, state, now):
    command = " ".join(command.strip().lower().split())
    notifications_enabled = bool(state.get("notifications_enabled", True))
    digest_enabled = bool(state.get("digest_enabled", True))

    if command == "/status":
        return status_text(state)
    if command == "/help":
        return "Befehle: /status, /alerts on|off, /digest on|off, /help"
    if command in ("/alerts on", "/notifications on"):
        state["notifications_enabled"] = True
        state["pending_digest"] = empty_digest()
        state["digest_window_started_at"] = now
        return "Benachrichtigungen sind AN. Der Sammelzeitraum beginnt jetzt neu."
    if command in ("/alerts off", "/notifications off"):
        state["notifications_enabled"] = False
        state["pending_digest"] = empty_digest()
        state["digest_window_started_at"] = now
        return "Benachrichtigungen sind AUS. Erkennung und Datenaufzeichnung laufen weiter."
    if command == "/digest on":
        state["digest_enabled"] = True
        state["pending_digest"] = empty_digest()
        state["digest_window_started_at"] = now
        return "Sammelzusammenfassungen sind AN. Der Sammelzeitraum beginnt jetzt neu."
    if command == "/digest off":
        state["digest_enabled"] = False
        state["pending_digest"] = empty_digest()
        state["digest_window_started_at"] = now
        return "Sammelzusammenfassungen sind AUS. Erkennung und Datenaufzeichnung laufen weiter."
    if command.startswith("/"):
        return "Unbekannter Befehl. Verfügbar: /status, /alerts on|off, /digest on|off, /help"
    return None


def process_commands(state, now):
    messages, _last_id = poll_commands(state.get("last_command_id"))
    for command_id, command in messages:
        if command_id:
            state["last_command_id"] = command_id
        reply = handle_command(command, state, now)
        save_state(state)
        if reply:
            push("BagOfHoney-Befehl", reply, priority="low", tags="speech_balloon")
    save_state(state)


def process_public_status_requests(state, now):
    messages, _last_id = poll_topic_messages(NTFY_URL, state.get("last_honeypot_status_id"))
    if not messages:
        return
    newest_id = messages[-1][0]
    if newest_id:
        state["last_honeypot_status_id"] = newest_id
    requested = any(" ".join(message.strip().lower().split()) == "/status" for _, message in messages)
    last_reply = int(state.get("last_public_status_reply_at", 0))
    save_state(state)
    if requested and now - last_reply >= 300:
        state["last_public_status_reply_at"] = now
        save_state(state)
        push("BagOfHoney-Status", status_text(state), priority="low", tags="information_source")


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
    state.setdefault("notifications_enabled", True)
    state.setdefault("digest_enabled", True)
    state.setdefault("pending_digest", empty_digest())
    state.setdefault("digest_window_started_at", now)
    process_commands(state, now)
    process_public_status_requests(state, now)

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
            "pending_digest": state.get("pending_digest", empty_digest()),
            "digest_window_started_at": state.get("digest_window_started_at", now),
            "notifications_enabled": state.get("notifications_enabled", True),
            "digest_enabled": state.get("digest_enabled", True),
            "last_command_id": state.get("last_command_id"),
        }
        save_state(state)
        if state["notifications_enabled"]:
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
    pending = state.get("pending_digest") or empty_digest()
    digest_window_started_at = int(state.get("digest_window_started_at", now))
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
            if state["notifications_enabled"] and state["digest_enabled"]:
                add_digest_event(
                    pending,
                    "malware",
                    f"{ip} ({cc or '-'}) — {fname or url or 'Datei'} — {fsize} B — SHA256 {sha[:12]}",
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

    for (ip, cc, _ua), reqs in hits_by_ip.items():
        if state["notifications_enabled"] and state["digest_enabled"]:
            add_digest_event(
                pending,
                "http",
                f"{ip} ({cc or '-'}) — {', '.join(reqs[:6])}",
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
            if state["notifications_enabled"] and state["digest_enabled"]:
                add_digest_event(pending, "bursts", f"{ip} ({cc or '-'}) — {cnt} Ereignisse/15 Min")

    state["seen_sha256"] = sorted(seen_sha)
    state["last_http_id"] = last_http_id
    state["http_cooldowns"] = http_cd
    state["burst_cooldowns"] = burst_cd
    state["pending_digest"] = pending
    state["digest_window_started_at"] = digest_window_started_at
    state["last_scan_at"] = now
    save_state(state)

    if now - digest_window_started_at >= DIGEST_INTERVAL:
        if state["notifications_enabled"] and state["digest_enabled"] and digest_count(pending):
            push(
                "BagOfHoney – Sammelstatus (30 Min)",
                format_digest(pending),
                priority="default",
                tags="honey_pot,bar_chart",
                click="http://map.edge.internal/",
            )
            state["pending_digest"] = empty_digest()
        state["digest_window_started_at"] = now
        save_state(state)


if __name__ == "__main__":
    main()
