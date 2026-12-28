"""Each test was a real hole, found in the audit of December 2026."""
import json
import os
import shutil
import subprocess

import pytest

from vuln_triage import __main__ as cli
from vuln_triage import crew, fix, guard, scan


def commit(root):
    subprocess.run("git init -q && git config user.name t && git config user.email t@t && git add -A && git commit -qm x",
                   shell=True, cwd=root, check=True)


def test_a_link_cannot_show_a_secret_to_the_ai(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text("PASSWORD=hunter2\n")
    (tmp_path / "notes.txt").symlink_to(".env")
    commit(tmp_path)
    repo = crew.Repo(tmp_path)
    assert "hunter2" not in str(repo.read_file("notes.txt")) + str(repo.search_code("password"))


@pytest.mark.parametrize("name", ["id_ed25519", ".npmrc", ".netrc", ".pypirc", "infra.tfstate", "store.jks", "cert.pfx",
                                  "service-account.json"])
def test_more_files_that_hold_keys_are_not_read(tmp_path, name):
    (tmp_path / name).write_text("hunter2\n")
    commit(tmp_path)
    assert crew.Repo(tmp_path).files == []


@pytest.mark.parametrize("files", [
    {"package.json": {"workspaces": ["a"]}, "a/package.json": {"dependencies": {"x": "someone/x"}}},
    {"package.json": {"overrides": {"x": "github:someone/x"}}},
    {"package.json": {"overrides": {"y": {"x": "git+https://localhost:1/x.git"}}}},
])
def test_packages_from_git_are_found_everywhere(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(json.dumps(text))
    assert fix.from_git(tmp_path) == ["x"]


def test_uv_cannot_be_told_to_write_somewhere_else(tmp_path):
    root, outside = tmp_path / "repo", tmp_path / "outside"
    root.mkdir()
    (root / "pyproject.toml").write_text('[project]\nname = "a"\nversion = "1"\nrequires-python = ">=3.11"\n'
                                         f'[tool.uv]\ncache-dir = "{outside}"\n')
    (root / "uv.lock").write_text('version = 1\nrequires-python = ">=3.11"\n')
    fix.update(root, "PyPI", "x", "1")
    assert not outside.exists()


def test_the_lockfile_cannot_write_to_the_terminal(capsys):
    f = scan.Finding(id="G", package="a\x1b[2J", ecosystem="PyPI", version="1\x1b[8m", summary="\u202eesrever")
    cli.show(crew.Result(finding=f, priority="now", verdict="used", reason="r"), "k", "/r")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out


def test_other_users_cannot_read_the_state(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "STATE", tmp_path / "state")
    guard.audit("x")
    assert (tmp_path / "state").stat().st_mode & 0o077 == 0


NESTED = {"name": "b", "version": "1.0.0", "lockfileVersion": 3, "packages": {
    "": {"name": "b", "version": "1.0.0", "dependencies": {"is-odd": "3.0.1"}},
    "node_modules/is-odd": {"version": "3.0.1", "dependencies": {"evil": "git+file:///nowhere/evil.git"}}}}


def test_a_git_package_inside_the_lockfile_is_found(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps(NESTED))
    assert fix.from_git(tmp_path) == ["evil"]


@pytest.mark.skipif(not shutil.which("npm"), reason="needs npm")
def test_npm_cannot_start_git_even_if_the_check_misses_it(tmp_path, monkeypatch):
    # npm before 11.10 ignores allow-git, so the check alone is not enough
    programs = tmp_path / "bin"
    programs.mkdir()
    (programs / "git").write_text(f"#!/bin/sh\ntouch {tmp_path}/started\nexit 1\n")
    (programs / "git").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    monkeypatch.setattr(fix, "from_git", lambda root: [])
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text(json.dumps(NESTED["packages"][""]))
    (project / "package-lock.json").write_text(json.dumps(NESTED))
    with pytest.raises(SystemExit):
        fix.update(project, "npm", "evil", "1.0.0")
    assert not (tmp_path / "started").exists()
