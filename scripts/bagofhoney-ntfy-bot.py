#!/usr/bin/env python3
"""Reply to BagOfHoney commands published on the existing ntfy topic."""
import json
import os
import time
import urllib.parse
import urllib.request

NTFY_BASE = "http://127.0.0.1:8098"
TOPIC = "honeypot"
BOT_HEADER = "BagOfHoney Bot:"
STATE_FILE = "/opt/ntfy/alerts-state.json"
CONTROL_FILE = "/opt/ntfy/alerts-control.json"
CURSOR_FILE = "/opt/ntfy/bagofhoney-command-cursor.json"


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def save_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_control():
    saved = load_json(CONTROL_FILE, {})
    return {
        "notifications_enabled": bool(saved.get("notifications_enabled", True)),
        "digest_enabled": bool(saved.get("digest_enabled", True)),
    }


def save_control(control):
    save_json(CONTROL_FILE, {
        "notifications_enabled": bool(control["notifications_enabled"]),
        "digest_enabled": bool(control["digest_enabled"]),
    })


def reply(title, body, priority="low", tags="robot"):
    req = urllib.request.Request(
        f"{NTFY_BASE}/{TOPIC}",
        data=body.encode("utf-8"),
        headers={"Title": f"{BOT_HEADER} {title}", "Priority": priority, "Tags": tags},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as response:
        response.read()


def status_text():
    control = load_control()
    state = load_json(STATE_FILE, {})
    last_scan = state.get("last_scan_at")
    if last_scan:
        last_scan_text = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(last_scan))
    else:
        last_scan_text = "noch kein erfolgreicher Scan"
    pending = state.get("pending_digest", {})
    pending_count = sum(int(bucket.get("count", 0)) for bucket in pending.values() if isinstance(bucket, dict))
    watcher = "initialisiert" if state.get("initialized") else "wartet auf Initialisierung"
    return (
        f"Watcher: {watcher}\n"
        f"Benachrichtigungen: {'AN' if control['notifications_enabled'] else 'AUS'}\n"
        f"Sammelzusammenfassung: {'AN' if control['digest_enabled'] else 'AUS'}\n"
        f"Wartende Ereignisse: {pending_count}\n"
        f"Letzter erfolgreicher Scan: {last_scan_text}"
    )


def handle_message(message):
    command = " ".join((message or "").strip().lower().split())
    if not command.startswith("/"):
        return
    if command == "/status":
        reply("Status", status_text(), tags="information_source")
        return
    if command == "/help":
        reply("Befehle", "/status\n/alerts on|off\n/digest on|off\n/help", tags="information_source")
        return

    control = load_control()
    if command in ("/alerts on", "/notifications on"):
        control["notifications_enabled"] = True
        save_control(control)
        reply("Benachrichtigungen AN", "Automatische Ereignisbenachrichtigungen sind wieder aktiv.")
    elif command in ("/alerts off", "/notifications off"):
        control["notifications_enabled"] = False
        save_control(control)
        reply("Benachrichtigungen AUS", "Erkennung läuft weiter; Ereignisbenachrichtigungen sind stumm.")
    elif command == "/digest on":
        control["digest_enabled"] = True
        save_control(control)
        reply("Sammelstatus AN", "Die 30-Minuten-Zusammenfassung ist wieder aktiv.")
    elif command == "/digest off":
        control["digest_enabled"] = False
        save_control(control)
        reply("Sammelstatus AUS", "Die 30-Minuten-Zusammenfassung ist pausiert.")
    else:
        reply("Unbekannter Befehl", "Nutze /help für die verfügbaren Befehle.", tags="question")


def listen_loop():
    cursor = load_json(CURSOR_FILE, {}).get("last_id")
    startup_time = int(time.time())
    while True:
        since = cursor or str(startup_time)
        url = f"{NTFY_BASE}/{TOPIC}/json?" + urllib.parse.urlencode({"since": since})
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/x-ndjson"})
            with urllib.request.urlopen(request, timeout=90) as response:
                for raw_line in response:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if event.get("event") != "message":
                        continue
                    message_id = event.get("id")
                    title = event.get("title") or ""
                    if title.startswith(BOT_HEADER):
                        if message_id:
                            cursor = message_id
                            save_json(CURSOR_FILE, {"last_id": cursor})
                        continue
                    handle_message(event.get("message", ""))
                    if message_id:
                        cursor = message_id
                        save_json(CURSOR_FILE, {"last_id": cursor})
        except Exception as exc:
            print(f"ntfy command listener reconnecting ({type(exc).__name__})", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    print(f"BagOfHoney command listener active on {NTFY_BASE}/{TOPIC}", flush=True)
    listen_loop()
