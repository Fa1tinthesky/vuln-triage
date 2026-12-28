"""Each test was a real hole, found in the audit of December 2026."""
import json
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
