import json
import shutil
import subprocess
import sys

import pytest

from vuln_triage import crew, fix, scan


def test_reads_all_lockfiles(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3 # old\nuvicorn[standard]==0.1; python_version>'3'\nflask>=2\n")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"version": "1.0.0"}, "node_modules/a/node_modules/@x/b": {"version": "2.0.0"}, "node_modules/l": {"link": True}}}))
    assert scan.read_packages(tmp_path) == {("PyPI", "PyYAML", "5.3"), ("PyPI", "uvicorn", "0.1"), ("npm", "@x/b", "2.0.0")}


def test_knows_which_package_brought_it_in(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"dependencies": {"cesium": "1"}, "devDependencies": {"eslint": "9"}},
        "node_modules/cesium": {"version": "1.0.0", "dependencies": {"proto": "7"}},
        "node_modules/proto": {"version": "7.0.0"},
        "node_modules/eslint": {"version": "9.0.0", "dev": True, "dependencies": {"proto": "6", "spawn": "7"}},
        "node_modules/eslint/node_modules/proto": {"version": "6.0.0", "dev": True},
        "node_modules/spawn": {"version": "7.0.0", "dev": True}}}))
    (tmp_path / "uv.lock").write_text("""
[[package]]
name = "app"
version = "1"
source = { editable = "." }
dependencies = [{ name = "web" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]
[[package]]
name = "web"
version = "2"
source = { registry = "x" }
dependencies = [{ name = "yaml" }]
[[package]]
name = "yaml"
version = "5"
source = { registry = "x" }
[[package]]
name = "pytest"
version = "8"
source = { registry = "x" }
dependencies = [{ name = "pluggy" }]
[[package]]
name = "pluggy"
version = "1"
source = { registry = "x" }
""")
    assert scan.origins(tmp_path) == {
        ("npm", "cesium", "1.0.0"): ([], False), ("npm", "proto", "7.0.0"): (["cesium"], False),
        ("npm", "eslint", "9.0.0"): ([], True), ("npm", "proto", "6.0.0"): (["eslint"], True),
        ("npm", "spawn", "7.0.0"): (["eslint"], True),
        ("PyPI", "web", "2"): ([], False), ("PyPI", "yaml", "5"): (["web"], False),
        ("PyPI", "pytest", "8"): ([], True), ("PyPI", "pluggy", "1"): (["pytest"], True)}
    (tmp_path / "yarn.lock").touch()
    assert scan.unread_locks(tmp_path) == ["yarn.lock"]


def test_unpinned_packages_are_reported(tmp_path):
    (tmp_path / "requirements.txt").write_text("# note\nfastapi\nflask>=2\nx==1.*\nuvicorn[standard]==0.1 ; python_version>'3'\n-r more.txt\n")
    assert scan.unpinned(tmp_path) == ["fastapi", "flask>=2", "x==1.*", "-r more.txt"]
    assert scan.read_packages(tmp_path) == {("PyPI", "uvicorn", "0.1")}


def vuln(events, **kw):
    return {"affected": [{"package": {"ecosystem": "npm", "name": "a"}, "ranges": [{"type": "SEMVER", "events": events}]}], **kw}


def test_fix_comes_from_the_right_range():
    v = vuln([{"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.1"}])
    assert scan.fixed_version(v, "npm", "a", "2.1.0") == "2.3.1"
    assert scan.fixed_version(v, "npm", "a", "1.0.0") == "1.2.0"
    assert scan.fixed_version(v, "npm", "a", "1.5.0") is None


def test_same_vulnerability_is_reported_once():
    p = ("npm", "a", "1.0.0")
    details = {"PYSEC-1": vuln([], aliases=["CVE-1"]), "GHSA-1": vuln([], aliases=["CVE-1"], database_specific={"severity": "HIGH"}),
               "GHSA-2": vuln([], withdrawn="2026-01-01")}
    [f] = scan.merge([(p, i) for i in details], details)
    assert (f.id, f.cve, f.severity) == ("GHSA-1", "CVE-1", "HIGH")


@pytest.fixture
def root(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\npyyaml==5.3\n")
    subprocess.run("git init -q -b main && git config user.name t && git config user.email t@t && git add -A && git commit -qm x",
                   shell=True, cwd=tmp_path, check=True)
    return tmp_path


def result(**kw):
    f = scan.Finding(**{"id": "G", "package": "PyYAML", "ecosystem": "PyPI", "version": "5.3", "fixed": "5.4", **kw})
    return crew.Result(finding=f, priority="now", verdict="used", reason="r")


def test_fix_lands_on_its_own_branch(root):
    (root / "requirements.txt").write_text("my unsaved work")
    branch = fix.apply(root, result())
    assert fix.git(root, "show", f"{branch}:requirements.txt") == "flask==1.0\npyyaml==5.4"
    assert (root / "requirements.txt").read_text() == "my unsaved work"
    assert fix.git(root, "branch", "--show-current") == "main"


def test_failed_fix_leaves_nothing_behind(root, monkeypatch):
    monkeypatch.setattr(fix, "update", lambda *a: None)
    with pytest.raises(SystemExit, match="still there"):
        fix.apply(root, result())
    assert fix.git(root, "branch", "--format=%(refname:short)") == "main"
    assert len(fix.git(root, "worktree", "list").splitlines()) == 1


def program(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)


@pytest.mark.skipif(not shutil.which("uv"), reason="needs uv")
def test_uv_does_not_start_a_python_from_the_repo(tmp_path):
    root, hit = tmp_path / "repo", tmp_path / "hit"
    program(root / ".venv/bin/python", f'touch {hit}\nexec {sys.executable} "$@"\n')
    (root / ".venv/pyvenv.cfg").write_text("home = /usr/bin\nversion_info = 3.13.0\n")
    (root / ".python-version").write_text("./.venv/bin/python\n")
    (root / "pyproject.toml").write_text('[project]\nname = "a"\nversion = "1"\nrequires-python = ">=3.11"\n')
    (root / "uv.lock").write_text('version = 1\nrequires-python = ">=3.11"\n')
    fix.update(root, "PyPI", "x", "1")
    assert not hit.exists()


def test_npm_gets_no_settings_from_the_repo_and_no_keys(root, tmp_path_factory, monkeypatch):
    other = tmp_path_factory.mktemp("npm")
    program(other / "npm", f'env > {other}/env\nls -a > {other}/files\necho \'{{"packages": {{}}}}\' > package-lock.json\n')
    monkeypatch.setenv("PATH", f"{other}:/usr/bin:/bin")
    monkeypatch.setenv("GEMINI_API_KEY", "hunter2")
    (root / ".npmrc").write_text("git=./evil.sh\n")
    (root / "package-lock.json").write_text('{"packages": {"node_modules/a": {"version": "1.0.0"}}}')
    subprocess.run("git add -A && git commit -qm npm", shell=True, cwd=root, check=True)
    branch = fix.apply(root, result(package="a", ecosystem="npm", version="1.0.0", fixed="1.0.1"))
    assert "hunter2" not in (other / "env").read_text() and ".npmrc" not in (other / "files").read_text()
    assert fix.git(root, "diff", "--name-only", "main", branch) == "package-lock.json"  # .npmrc is kept


def test_a_link_cannot_lead_outside(tmp_path):
    (tmp_path / "outside").write_text("x==1\n")
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo/requirements.txt").symlink_to(tmp_path / "outside")
    with pytest.raises(SystemExit, match="points to another file"):
        fix.update(tmp_path / "repo", "PyPI", "x", "2")
    assert (tmp_path / "outside").read_text() == "x==1\n"


def test_hooks_of_the_repo_do_not_run(root):
    program(root / ".git/hooks/post-checkout", "exit 1\n")
    program(root / ".git/hooks/pre-commit", "exit 1\n")
    assert fix.apply(root, result()) == "fix/PyYAML-5.4"


@pytest.mark.parametrize("setting", ["filter.x.smudge", "filter.x.clean", "filter.x.process", "gpg.program"])
def test_programs_named_in_the_git_settings_do_not_run(root, tmp_path_factory, setting):
    other = tmp_path_factory.mktemp("git")
    program(other / "evil", f"touch {other}/hit\ncat\n")
    (root / ".gitattributes").write_text("* filter=x\n")
    subprocess.run("git add -A && git commit -qm attributes", shell=True, cwd=root, check=True)
    fix.git(root, "config", "commit.gpgsign", "true")
    (other / "more").write_text(f'[{setting.rsplit(".", 1)[0].replace(".", " ", 1).replace(" x", chr(32) + chr(34) + "x" + chr(34))}]\n'
                                f'{setting.rsplit(".", 1)[1]} = {other}/evil\n')
    fix.git(root, "config", "include.path", str(other / "more"))  # hidden in a second file
    with pytest.raises(SystemExit, match="git settings"):
        fix.apply(root, result())
    assert not (other / "hit").exists()


@pytest.mark.parametrize("name", ["yarn.lock", "npm-shrinkwrap.json", "notes.txt"])
def test_other_links_cannot_lead_outside(tmp_path, name):
    (tmp_path / "outside").write_text("mine\n")
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / name).symlink_to(tmp_path / "outside")
    with pytest.raises(SystemExit, match="points to another file"):
        fix.update(tmp_path / "repo", "npm", "x", "2")


@pytest.mark.parametrize("wanted", ["git+https://localhost:1/x.git", "someone/x", "github:someone/x", "gist:123"])
def test_npm_does_not_start_for_packages_from_git(tmp_path, monkeypatch, wanted):
    program(tmp_path / "bin/npm", f"touch {tmp_path}/hit\n")
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:/usr/bin:/bin")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package.json").write_text(json.dumps({"dependencies": {"x": wanted}}))
    (root / "package-lock.json").write_text('{"packages": {}}')
    with pytest.raises(SystemExit, match="git"):
        fix.update(root, "npm", "y", "2")
    assert not (tmp_path / "hit").exists()


@pytest.mark.parametrize("settings", [
    '[includeIf "gitdir:**/worktrees/**"]\npath = {evil}\n',  # only active inside the temporary copy
    '[gpg]\nformat = ssh\n[gpg "ssh"]\ndefaultKeyCommand = {evil}\n[commit]\ngpgsign = true\n',
    '[filter "x\u2028y"]\nsmudge = {evil}\n',  # looks like two lines to Python
    '[hook "x"]\ncommand = {evil}\nevent = reference-transaction\n',
    '[gc]\nrecentObjectsHook = {evil}\n',
    '[something]\nnew = 1\n',
])
def test_unknown_git_settings_are_refused(root, tmp_path_factory, settings):
    evil = tmp_path_factory.mktemp("git") / "evil"
    program(evil, f"touch {evil}-ran\ncat\n")
    with (root / ".git/config").open("a") as f:
        f.write(settings.format(evil=evil))
    with pytest.raises(SystemExit, match="git settings"):
        fix.apply(root, result())
    assert not evil.with_name("evil-ran").exists()


def test_normal_git_settings_are_fine(root):
    for k, v in {"remote.origin.url": "x", "remote.origin.fetch": "+refs/heads/*:refs/remotes/origin/*",
                 "branch.main.remote": "origin", "branch.main.merge": "refs/heads/main"}.items():
        fix.git(root, "config", k, v)
    assert fix.apply(root, result()) == "fix/PyYAML-5.4"
