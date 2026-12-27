"""Applies one approved fix on its own git branch, in a temporary copy. Your working folder is never touched."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.version import InvalidVersion, Version

from . import guard
from .crew import Result
from .scan import read_packages

EDITED = ("requirements.txt", "uv.lock", "pyproject.toml", "package.json", "package-lock.json")


def git(root: Path, *args: str) -> str:
    return subprocess.run([*guard.GIT, "-C", str(root), *args], check=True, capture_output=True, text=True,
                          env=guard.clean_env()).stdout.strip()


def update(root: Path, ecosystem: str, name: str, version: str) -> None:
    """Change the lockfiles. No code from the repo or a package may run, and no key may reach these programs.

    uv would start a Python that the repo brings along, and npm would start any program that the repo's .npmrc names.
    """
    if links := [n for n in EDITED if (root / n).is_symlink()]:
        raise SystemExit(f"{', '.join(links)} points to another file, so it is not changed")
    commands = []
    if ecosystem == "PyPI":
        if (f := root / "requirements.txt").exists():
            pin = re.compile(rf"^({re.escape(name)}(?:\[[^\]]*\])?==)[^\s;#]+", re.I | re.M)
            f.write_text(pin.sub(lambda m: m[1] + version, f.read_text()))
        if (root / "uv.lock").exists():
            commands.append(["uv", "lock", "--no-build", "--python", sys.executable, "--upgrade-package", f"{name}=={version}"])
    elif (root / "package-lock.json").exists():
        commands.append(["npm", "update", name, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"])
    npmrc = root / ".npmrc"
    settings = npmrc.read_bytes() if npmrc.is_file() and not npmrc.is_symlink() else None
    npmrc.unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory() as empty:
            # an empty home also keeps the user's own registry logins away
            env = guard.clean_env(HOME=empty, XDG_CONFIG_HOME=empty, UV_PROJECT_ENVIRONMENT=f"{empty}/venv",
                                  UV_PYTHON_DOWNLOADS="never")
            env.pop("SSH_AUTH_SOCK", None)
            for c in commands:
                r = subprocess.run(c, cwd=root, capture_output=True, text=True, timeout=180, env=env)
                if r.returncode:
                    raise SystemExit(f"{c[0]} could not update {name}: {r.stderr.strip()[-400:]}")
    finally:
        if settings is not None:
            npmrc.write_bytes(settings)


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
            git(tree, "add", "--", *(n for n in EDITED if (tree / n).exists()))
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
