"""Facts only, no AI: what is installed, what is known to be vulnerable, and what attackers already use."""
import json
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OTHER_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "poetry.lock", "Pipfile.lock")  # not read
EPSS = "https://api.first.org/data/v1/epss"
SEVERITIES = ["UNKNOWN", "LOW", "MODERATE", "HIGH", "CRITICAL"]


class Finding(BaseModel):
    id: str
    cve: str | None = None
    package: str
    ecosystem: str
    version: str
    fixed: str | None = None
    severity: str = "UNKNOWN"
    summary: str = ""
    details: str = ""
    via: list[str] = []  # the packages that brought it in, empty when the project itself asks for it
    dev: bool = False  # only installed for development
    exploited: bool = False  # listed in CISA's catalogue of vulnerabilities used in real attacks
    epss: float = 0.0  # FIRST's estimate that it is attacked in the next 30 days, 0 to 1


def read_packages(repo: Path) -> set[tuple[str, str, str]]:
    """Return (ecosystem, name, version) for every pinned package in the lockfiles at the top of repo."""
    found, seen = set(), False
    if (f := repo / "uv.lock").exists():
        seen = True
        for p in tomllib.loads(f.read_text())["package"]:
            if "registry" in p.get("source", {}) and "version" in p:
                found.add(("PyPI", p["name"], p["version"]))
    if (f := repo / "requirements.txt").exists():
        seen = True
        for line in f.read_text().splitlines():
            if m := re.match(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;#*]+)(?=[\s;#]|$)", line):
                found.add(("PyPI", m[1], m[2]))
    if (f := repo / "package-lock.json").exists():
        seen = True
        for path, p in json.loads(f.read_text()).get("packages", {}).items():
            if "node_modules/" in path and "version" in p and not p.get("link"):
                found.add(("npm", p.get("name") or path.rsplit("node_modules/", 1)[1], p["version"]))
    if not seen:
        raise SystemExit(f"No uv.lock, requirements.txt or package-lock.json in {repo}")
    return found


def origins(repo: Path) -> dict[tuple[str, str, str], tuple[list[str], bool]]:
    """For each locked package: which packages brought it in (empty if the project did), and if it is only for development."""
    parents, production = {}, set()  # a parent of None is the project itself
    if (f := repo / "package-lock.json").exists():
        locked = json.loads(f.read_text()).get("packages", {})

        def name(path):
            return locked[path].get("name") or path.rsplit("node_modules/", 1)[1]

        for path, p in locked.items():
            own = "node_modules/" not in path  # the project or one of its workspaces
            kinds = ("dependencies", "optionalDependencies", "peerDependencies", *(("devDependencies",) if own else ()))
            for wanted in {n for k in kinds for n in p.get(k, {})}:
                # like Node: look in the package's own folder first, then further up
                base = path
                while (at := f"{base}/node_modules/{wanted}".lstrip("/")) not in locked and base:
                    base = base.rpartition("node_modules/")[0].rstrip("/")
                if at in locked and "version" in locked[at]:
                    key = ("npm", name(at), locked[at]["version"])
                    parents.setdefault(key, set()).add(None if own else name(path))
                    if not (locked[at].get("dev") or locked[at].get("devOptional")):
                        production.add(key)
    if (f := repo / "uv.lock").exists():
        locked = tomllib.loads(f.read_text())["package"]
        # shortcut: goes by name only, so two locked versions of one package share their parents
        keys, runtime = {}, {}
        for p in locked:
            keys.setdefault(p["name"], []).append(("PyPI", p["name"], p.get("version", "")))
        for p in locked:
            own = "registry" not in p.get("source", {})
            needs = [*p.get("dependencies", []), *(d for ds in p.get("optional-dependencies", {}).values() for d in ds)]
            runtime.setdefault(p["name"], set()).update(d["name"] for d in needs)
            dev = [d for ds in p.get("dev-dependencies", {}).values() for d in ds] if own else []
            for d in [*needs, *dev]:
                for key in keys.get(d["name"], []):
                    parents.setdefault(key, set()).add(None if own else p["name"])
        queue, reached = [p["name"] for p in locked if "registry" not in p.get("source", {})], set()
        while queue:
            if (n := queue.pop()) not in reached:
                reached.add(n)
                queue += runtime.get(n, ())
        production |= {key for n in reached for key in keys.get(n, [])}
    return {key: ([] if None in who else sorted(who), key not in production) for key, who in parents.items()}


def unread_locks(repo: Path) -> list[str]:
    return [name for name in OTHER_LOCKS if (repo / name).exists()]


def unpinned(repo: Path) -> list[str]:
    """Lines of requirements.txt that cannot be checked, because they name no exact version."""
    f = repo / "requirements.txt"
    lines = [line.split("#")[0].strip() for line in f.read_text().splitlines()] if f.exists() else []
    return [line for line in lines if line and not re.match(r"[A-Za-z0-9._-]+(\[[^\]]*\])?==[^\s;*]+(\s|;|$)", line)]


def fixed_version(vuln: dict, ecosystem: str, name: str, version: str) -> str | None:
    """The version that ends the affected range this version is in."""
    try:
        current = Version(version)
        for affected in vuln.get("affected", []):
            pkg = affected.get("package", {})
            if pkg.get("ecosystem") != ecosystem or pkg.get("name", "").lower() != name.lower():
                continue
            for r in affected.get("ranges", []):
                if r["type"] == "GIT":
                    continue
                start = None
                for event in r["events"]:
                    if "introduced" in event:
                        start = Version(event["introduced"])
                    elif "fixed" in event and start is not None and start <= current < Version(event["fixed"]):
                        return event["fixed"]
    except InvalidVersion:
        pass
    return None


def query_osv(http: httpx.Client, packages: list) -> dict[str, tuple]:
    ids, queue = {}, [(p, {"package": {"ecosystem": p[0], "name": p[1]}, "version": p[2]}) for p in packages]
    while queue:
        batch, queue = queue[:1000], queue[1000:]
        r = http.post(f"{OSV}/querybatch", json={"queries": [q for _, q in batch]}).raise_for_status()
        for (p, q), result in zip(batch, r.json()["results"], strict=True):
            for v in result.get("vulns", []):
                ids.setdefault((p, v["id"]))
            if token := result.get("next_page_token"):
                queue.append((p, {**q, "page_token": token}))
    return ids


def scan(repo: Path) -> list[Finding]:
    packages = sorted(read_packages(repo))
    with httpx.Client(timeout=40, follow_redirects=True) as http, ThreadPoolExecutor(8) as pool:
        hits = list(query_osv(http, packages))
        if not hits:
            return []
        names = sorted({i for _, i in hits})
        details = dict(zip(names, pool.map(lambda i: http.get(f"{OSV}/vulns/{i}").raise_for_status().json(), names)))
        findings = merge(hits, details)
        exploited = {v["cveID"] for v in http.get(KEV).raise_for_status().json()["vulnerabilities"]}
        cves = sorted({f.cve for f in findings if f.cve})
        scores = {}
        for i in range(0, len(cves), 50):
            data = http.get(EPSS, params={"cve": ",".join(cves[i:i + 50])}).raise_for_status().json()["data"]
            scores |= {d["cve"]: float(d["epss"]) for d in data}
    came_from = origins(repo)
    for f in findings:
        f.exploited, f.epss = f.cve in exploited, scores.get(f.cve, 0.0)
        f.via, f.dev = came_from.get((f.ecosystem, f.package, f.version), ([], False))
    return sorted(findings, key=risk, reverse=True)


def merge(hits: list, details: dict) -> list[Finding]:
    """One finding per vulnerability: databases publish the same one under several names."""
    findings, known = [], set()
    # GitHub's records come first because they carry a severity
    for package, vid in sorted(hits, key=lambda h: (h[0], not h[1].startswith("GHSA"), h[1])):
        v = details[vid]
        names = {vid, *v.get("aliases", [])}
        if v.get("withdrawn") or any((package, n) in known for n in names):
            continue
        known |= {(package, n) for n in names}
        severity = str(v.get("database_specific", {}).get("severity", "")).upper()
        findings.append(Finding(
            id=vid, cve=min((n for n in names if n.startswith("CVE-")), default=None),
            ecosystem=package[0], package=package[1], version=package[2], fixed=fixed_version(v, *package),
            severity=severity if severity in SEVERITIES else "UNKNOWN",
            summary=v.get("summary", ""), details=v.get("details", "")[:1500],
        ))
    return findings


def risk(f: Finding) -> tuple:
    return f.exploited, SEVERITIES.index(f.severity), f.epss
