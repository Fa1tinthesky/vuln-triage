import argparse
import asyncio
import hashlib
import json
import os
import unicodedata
from pathlib import Path

from . import crew, fix, guard, scan


def clean(text: str) -> str:
    """Lockfiles, advisories and AI answers are untrusted: no control characters or invisible ones that reorder text."""
    return "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in text)


def warn(repo: Path) -> None:
    if skipped := scan.unpinned(repo):
        print(f"NOT CHECKED, no exact version in requirements.txt: {clean(', '.join(skipped))}")
    if locks := scan.unread_locks(repo):
        print(f"NOT CHECKED, this tool can't read: {', '.join(locks)}. The versions there may differ.")


def proposal_id(repo: str, f: scan.Finding) -> str:
    """One id per repo and version, so an approval can't land on another project's fix."""
    return f"{f.id}-{hashlib.sha256(json.dumps([repo, f.package, f.version]).encode()).hexdigest()[:8]}"


def show(r: crew.Result, key: str, repo: str) -> None:
    f = r.finding
    print("\n" + clean(f"[{r.priority.upper()}] {f.package} {f.version} -> {f.fixed or 'no fix yet'}  {key}"))
    print(f"  In {clean(repo)}")
    print(f"  {f.severity}, attack chance {f.epss:.1%}{', USED IN REAL ATTACKS' if f.exploited else ''}")
    came = [f"by {crew.names(f.via)}"] if f.via else []
    if f.via or f.dev:
        came.append("only for development" if f.dev else "for production")
    for label, text in (("Installed", ", ".join(came)), ("What", f.summary), (r.verdict, r.reason),
                        ("Proof", r.evidence), ("Could break", r.what_could_break), ("Judged by", r.model)):
        if text:
            print(f"  {label}: {clean(text)}")


def main() -> None:
    try:
        command()
    except guard.Blocked as e:
        raise SystemExit(str(e))
    except SystemExit as e:  # its text can come from npm or uv, which repeat what the project says
        raise SystemExit(clean(e.code) if isinstance(e.code, str) else e.code) from None


def command() -> None:
    p = argparse.ArgumentParser(prog="vuln-triage")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("scan", "list known vulnerabilities, no AI"), ("triage", "let the agents judge them")):
        sub.add_parser(name, help=text).add_argument("repo", type=Path)
    sub.add_parser("list", help="proposals waiting for you")
    for name in ("approve", "reject"):
        sub.add_parser(name).add_argument("id")
    sub.add_parser("alerts", help="set up phone alerts and send a test")
    a = p.parse_args()
    store = guard.STATE / "proposals.json"
    waiting = json.loads(store.read_text()) if store.exists() else {}

    if a.cmd == "alerts":
        t = guard.topic(create=True)
        print(f"Install the ntfy app and subscribe to this topic. Keep it private:\n\n  {t}\n")
        input("Press Enter when you have subscribed, to send a test. ")
        guard.notify("vuln-triage test", "Alerts work.")
        print("Sent.")
    elif a.cmd == "scan":
        warn(a.repo)
        findings = scan.scan(a.repo)
        for f in findings:
            print(clean(f"{f.severity:<9} {f.epss:>6.1%} {'ATTACKED ' if f.exploited else ''}{f.package} {f.version} -> "
                        f"{f.fixed or '?'}  {f.id}  {f.summary[:80]}"))
        print(f"{len(findings)} known vulnerabilities")
    elif a.cmd == "triage":
        guard.topic()
        if not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")):
            raise SystemExit("Set GEMINI_API_KEY first")
        warn(a.repo)
        repo = crew.Repo(a.repo)
        findings = scan.scan(a.repo)
        if not findings:
            return print("No known vulnerabilities")
        results = asyncio.run(crew.run(findings, repo))
        for r in results:
            key = proposal_id(str(repo.root), r.finding)
            show(r, key, str(repo.root))
            waiting[key] = {"repo": str(repo.root), "result": r.model_dump()}
            guard.audit("proposal", **{"vulnerability.id": r.finding.id, "event.severity": r.priority})
        store.write_text(json.dumps(waiting, indent=1))
        if rest := len(findings) - len(results):
            print(f"\nNOT LOOKED AT: {rest} more findings. See them all with: vuln-triage scan {a.repo}")
        print("\nNothing has changed yet. Next: vuln-triage approve <id>, or reject <id>")
    elif a.cmd == "list":
        for key, w in waiting.items():
            show(crew.Result(**w["result"]), key, w["repo"])
    else:
        if a.id not in waiting:
            raise SystemExit("No such proposal")
        w = waiting[a.id]
        who = {"vulnerability.id": a.id, "user.name": os.environ.get("USER", "unknown")}
        if a.cmd == "approve":
            try:
                branch = fix.apply(Path(w["repo"]), crew.Result(**w["result"]))
            except BaseException:
                guard.audit("approve", "failure", **who)
                raise
            print(f"Committed on branch {branch} in {w['repo']}. Nothing was pushed.")
            if locks := scan.unread_locks(Path(w["repo"])):
                print(f"NOT UPDATED: {', '.join(locks)}. Update {w['result']['finding']['package']} there yourself.")
        guard.audit(a.cmd, **who)
        del waiting[a.id]
        store.write_text(json.dumps(waiting, indent=1))


if __name__ == "__main__":
    main()
