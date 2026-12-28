"""Applies one approved fix on its own git branch, in a temporary copy. Your working folder is never touched."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.version import InvalidVersion, Version

from . import guard
from .crew import Result
from .scan import read_packages

EDITED = ("requirements.txt", "uv.lock", "pyproject.toml", "package.json", "package-lock.json",
          "npm-shrinkwrap.json", "yarn.lock")


def git(root: Path, *args: str) -> str:
    return subprocess.run([*guard.GIT, "-C", str(root), *args], check=True, capture_output=True, text=True,
                          env=guard.clean_env()).stdout.strip()


# Everything else is refused. Many git settings can start a program, and new versions add more.
HARMLESS = re.compile(
    r"core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks|autocrlf|eol)"
    r"|user\.(name|email)|init\.defaultbranch|pull\.(rebase|ff)|push\.(default|autosetupremote)"
    r"|extensions\.(objectformat|refstorage)|lfs\.repositoryformatversion"
    r"|remote\..+\.(url|pushurl|fetch|tagopt|prune|gh-resolved)|submodule\..+\.(url|active)"
    r"|branch\..+\.(remote|merge|rebase|pushremote|description|vscode-merge-base|github-pr-owner-number|gh-merge-base)", re.I | re.S)


def check_settings(root: Path) -> None:
    """A copied project can bring a .git/config that names programs, and git would start them."""
    parts = git(root, "config", "--list", "-z", "--includes", "--show-scope", "--name-only").split("\0")
    for scope, key in zip(parts[::2], parts[1::2]):
        if scope not in ("system", "global", "command") and not HARMLESS.fullmatch(key):
            raise SystemExit(f"The project's git settings contain {key!r}, which could start a program. Nothing was changed. "
                             "If you trust it, make the update by hand.")


def from_git(root: Path) -> list[str]:
    """Packages that npm would download with git and then prepare by running npm inside them."""
    def pairs(wanted):
        for n, v in (wanted or {}).items():
            yield from pairs(v) if isinstance(v, dict) else [(n, str(v))]  # overrides can be nested

    # workspaces have their own package.json, and npm reads those too
    packages = [json.loads(f.read_text()) for f in root.rglob("package.json")]
    locked = {}
    for lock in ("package-lock.json", "npm-shrinkwrap.json"):
        if (root / lock).exists():
            locked |= json.loads((root / lock).read_text()).get("packages", {})
    packages += locked.values()  # npm believes what the lockfile says a package needs
    wanted = [p for package in packages for k in ("dependencies", "devDependencies", "optionalDependencies",
                                                  "peerDependencies", "overrides") for p in pairs(package.get(k))]
    found = [n for n, v in wanted if ("/" in v or v.startswith("gist:"))
             and not v.startswith(("npm:", "file:", "link:", "workspace:", "./", "../"))]
    found += [n for n, p in locked.items() if str(p.get("resolved", "")).startswith("git")]
    return list(dict.fromkeys(found))


def update(root: Path, ecosystem: str, name: str, version: str) -> None:
    """Change the lockfiles. No code from the repo or a package may run, and no key may reach these programs.

    uv would start a Python that the repo brings along, and npm would start any program that the repo's .npmrc names.
    """
    links = [p.name for p in root.iterdir() if p.is_symlink()
             and (p.name in EDITED or not p.resolve().is_relative_to(root.resolve()))]
    if links:
        raise SystemExit(f"{', '.join(links)} points to another file, so it is not changed")
    commands = []
    if ecosystem == "PyPI":
        if (f := root / "requirements.txt").exists():
            pin = re.compile(rf"^({re.escape(name)}(?:\[[^\]]*\])?==)[^\s;#]+", re.I | re.M)
            f.write_text(pin.sub(lambda m: m[1] + version, f.read_text()))
        if (root / "uv.lock").exists():
            commands.append(["uv", "lock", "--no-build", "--python", sys.executable, "--upgrade-package", f"{name}=={version}"])
    elif (root / "package-lock.json").exists():
        if names := from_git(root):
            raise SystemExit(f"{', '.join(names)} comes from git, not from the npm registry. Update by hand.")
        commands.append(["npm", "update", name, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"])
    npmrc = root / ".npmrc"
    settings = npmrc.read_bytes() if npmrc.is_file() and not npmrc.is_symlink() else None
    npmrc.unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory() as empty:
            # an empty home also keeps the user's own registry logins away
            env = guard.clean_env(HOME=empty, XDG_CONFIG_HOME=empty, UV_PROJECT_ENVIRONMENT=f"{empty}/venv",
                                  UV_CACHE_DIR=f"{empty}/cache",  # the project could name any folder
                                  UV_PYTHON_DOWNLOADS="never", npm_config_ignore_scripts="true",
                                  # npm before 11.10 ignores allow-git, so it also gets a git that doesn't exist
                                  npm_config_git=f"{empty}/no-git", npm_config_allow_git="none")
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
    check_settings(root)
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
