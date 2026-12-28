"""Usage guard: any AI use reaches your phone, and a hard daily limit stops the rest."""
import fcntl
import json
import os
import secrets
from datetime import UTC, date, datetime
from pathlib import Path

import httpx

STATE = Path(os.environ.get("VT_STATE", Path.home() / ".local/state/vuln-triage"))
SERVER = os.environ.get("VT_NTFY_SERVER", "https://ntfy.sh")
LIMIT = int(os.environ.get("VT_DAILY_LIMIT", 40))


# The scanned repo is not trusted, so its hooks and settings must not start programs
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]


def clean_env(**extra: str) -> dict[str, str]:
    """What other programs get to see. No keys or tokens."""
    keep = ("PATH", "HOME", "USER", "LANG", "XDG_CONFIG_HOME", "SSH_AUTH_SOCK")
    return {k: os.environ[k] for k in keep if k in os.environ} | {"GIT_NO_LAZY_FETCH": "1"} | extra


def state() -> Path:
    """The folder names your projects and their holes, so only you may read it."""
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    return STATE


class Blocked(RuntimeError):
    pass


def topic(create=False) -> str:
    # anyone who knows the topic can read the alerts, so it is random and they never name a repo
    f = STATE / "ntfy-topic"
    if create and not f.exists():
        state()
        f.touch(mode=0o600)
        f.write_text("vt-" + secrets.token_urlsafe(18))
    if not f.exists():
        raise Blocked("Phone alerts are not set up, so the AI stays off. Run: vuln-triage alerts")
    return f.read_text().strip()


def notify(title: str, text: str) -> None:
    try:
        httpx.post(f"{SERVER}/{topic()}", content=text, headers={"Title": title, "Priority": "high"},
                   timeout=10).raise_for_status()
    except httpx.HTTPError as e:
        raise Blocked(f"Could not send the phone alert, so the AI stays off: {type(e).__name__}") from e


def count_call() -> int:
    """Call before every AI request. Alerts on the first of the day and at the limit, then refuses."""
    topic()
    with open(STATE / "usage.json", "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        usage = json.loads(f.read() or "{}")
        today = date.today().isoformat()
        if usage.get("day") != today:
            usage = {"day": today, "calls": 0, "alerted": 0}
        if usage["calls"] < LIMIT:
            usage["calls"] += 1
            blocked = False
        else:
            blocked = True
        # level 1: used at all, level 2: limit reached. Saved only once sent, so a failed alert is retried.
        level = 2 if blocked else 1
        try:
            if usage["alerted"] < level:
                notify(*(("AI limit reached", f"All {LIMIT} calls for today are used. The AI is off until tomorrow.")
                         if blocked else
                         ("AI was used", "The first AI call today was just made. If that wasn't you, revoke the key.")))
                usage["alerted"] = level
        finally:
            f.seek(0)
            f.truncate()
            f.write(json.dumps(usage))
    if blocked:
        raise Blocked(f"Daily limit of {LIMIT} AI calls reached")
    return usage["calls"]


def audit(action: str, outcome: str = "success", **fields) -> None:
    """One JSON line per event, with Elastic Common Schema names so a SIEM can read it."""
    state()
    event = {"@timestamp": datetime.now(UTC).isoformat(), "event.action": action, "event.outcome": outcome,
             "service.name": "vuln-triage", **fields}
    with open(STATE / "audit.jsonl", "a") as f:
        f.write(json.dumps(event) + "\n")
