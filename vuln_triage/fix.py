"""Applies one approved fix on its own git branch, in a temporary copy. Your working folder is never touched."""
import re
import subprocess
import tempfile
from pathlib import Path

from packaging.version import InvalidVersion, Version

from .crew import Result
from .scan import read_packages


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


def update(root: Path, ecosystem: str, name: str, version: str) -> None:
    """Change the lockfiles. No package code runs: uv may not build and npm may not run scripts."""
    commands = []
    if ecosystem == "PyPI":
        if (f := root / "requirements.txt").exists():
            pin = re.compile(rf"^({re.escape(name)}(?:\[[^\]]*\])?==)[^\s;#]+", re.I | re.M)
            f.write_text(pin.sub(lambda m: m[1] + version, f.read_text()))
        if (root / "uv.lock").exists():
            commands.append(["uv", "lock", "--no-build", "--upgrade-package", f"{name}=={version}"])
    elif (root / "package-lock.json").exists():
        commands.append(["npm", "update", name, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"])
    for c in commands:
        r = subprocess.run(c, cwd=root, capture_output=True, text=True, timeout=180)
        if r.returncode:
            raise SystemExit(f"{c[0]} could not update {name}: {r.stderr.strip()[-400:]}")


def apply(root: Path, r: Result) -> str:
    f = r.finding
    if not f.fixed:
        raise SystemExit(f"No fixed version of {f.package} is known")
    branch = re.sub(r"[^A-Za-z0-9._/-]", "-", f"fix/{f.package.lstrip('@')}-{f.fixed}")
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "tree"
        git(root, "worktree", "add", "-q", "-b", branch, str(tree), "HEAD")
        done = False
        try:
            update(tree, f.ecosystem, f.package, f.fixed)
            left = [v for e, n, v in read_packages(tree)
                    if e == f.ecosystem and n.lower() == f.package.lower() and older(v, f.fixed)]
            if left:
                raise SystemExit(f"{f.package} {', '.join(left)} is still there: another package holds it back. "
                                 "Update that one by hand.")
            git(tree, "add", "-u")
            git(tree, "commit", "-q", "-m", f"Update {f.package} to {f.fixed}", "-m", f"Fixes {f.cve or f.id}.")
            done = True
        finally:
            git(root, "worktree", "remove", "--force", str(tree))
            if not done:
                git(root, "branch", "-D", branch)
    return branch


def older(version: str, fixed: str) -> bool:
    try:
        return Version(version) < Version(fixed)
    except InvalidVersion:
        return version != fixed
