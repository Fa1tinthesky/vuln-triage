import asyncio
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.genai import errors, types

from vuln_triage import __main__ as cli
from vuln_triage import crew, guard
from vuln_triage.scan import Finding


class Fake(BaseLlm):
    """Answers with prepared replies and records what each agent was shown."""
    model: str = "fake"
    replies: list = []
    seen: list = []

    async def generate_content_async(self, llm_request, stream=False):
        self.seen.append(llm_request)
        r = self.replies.pop(0)
        part = types.Part(function_call=types.FunctionCall(name=r[0], args=r[1])) if isinstance(r, tuple) \
            else types.Part(text=json.dumps(r))
        yield LlmResponse(content=types.Content(role="model", parts=[part]))


@pytest.fixture
def phone(tmp_path, monkeypatch):
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.headers["Title"], self.rfile.read(int(self.headers["Content-Length"])).decode()))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a): pass

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(guard, "STATE", tmp_path / "state")
    monkeypatch.setattr(guard, "SERVER", f"http://127.0.0.1:{server.server_port}")
    guard.topic(create=True)
    yield got
    server.shutdown()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("import yaml\n\ndata = yaml.load(body)\n")
    (root / "prod.env").write_text("KEY=hunter2")
    (root / "outside").symlink_to("/etc/passwd")
    subprocess.run("git init -q && git add -A", shell=True, cwd=root, check=True)
    return crew.Repo(root)


def finding(id="GHSA-a", **kw):
    return Finding(**{"id": id, "package": "pyyaml", "ecosystem": "PyPI", "version": "5.3", "fixed": "5.4",
                      "severity": "CRITICAL", **kw})


@pytest.mark.anyio
async def test_whole_crew(phone, repo):
    llm = Fake(replies=[
        ("search_code", {"text": "yaml.load"}),
        {"verdicts": [{"id": "GHSA-a", "verdict": "used", "reason": "loads input", "file": "app.py", "line": 3}]},
        {"notes": [{"id": "GHSA-a", "title": "Update pyyaml", "what_could_break": "nothing"}]},
    ])
    [r] = await crew.run([finding()], repo, llm)
    assert (r.priority, r.evidence, r.title) == ("now", "app.py:3: data = yaml.load(body)", "Update pyyaml")
    assert "GHSA-a" in str(llm.seen[0].contents) and "app.py:3" in str(llm.seen[1].contents)
    assert [t for t, _ in phone] == ["AI was used"]


@pytest.mark.anyio
@pytest.mark.parametrize("picks, looked_at", [
    ([], ["GHSA-attacked", "GHSA-high", "GHSA-1", "GHSA-2"]),
    (["GHSA-made-up", "GHSA-low"], ["GHSA-attacked", "GHSA-low", "GHSA-high", "GHSA-1"]),
])
async def test_a_bad_pick_cannot_lose_a_finding(phone, repo, picks, looked_at):
    found = [finding("GHSA-low", severity="LOW"), finding("GHSA-1", severity="MODERATE", epss=0.2),
             finding("GHSA-2", severity="MODERATE", epss=0.1), finding("GHSA-high", severity="HIGH"),
             finding("GHSA-attacked", severity="LOW", exploited=True)]
    llm = Fake(replies=[{"picks": [{"id": i, "reason": "x"} for i in picks]}, {"verdicts": []}, {"notes": []}])
    results = await crew.run(found, repo, llm)
    assert {r.finding.id for r in results} == set(looked_at)
    assert {r.verdict for r in results} == {"unclear"}


@pytest.mark.anyio
async def test_limit_stops_the_ai_and_alerts(phone, repo, monkeypatch):
    monkeypatch.setattr(guard, "LIMIT", 1)
    llm = Fake(replies=[("search_code", {"text": "yaml.load"})])
    with pytest.raises(Exception, match="Daily limit"):
        await crew.run([finding()], repo, llm)
    assert len(llm.seen) == 1 and [t for t, _ in phone] == ["AI was used", "AI limit reached"]


@pytest.mark.anyio
async def test_no_alert_no_ai(phone, repo, monkeypatch):
    monkeypatch.setattr(guard, "SERVER", "http://127.0.0.1:1")
    llm = Fake(replies=[{"picks": []}])
    with pytest.raises(Exception, match="phone alert"):
        await crew.run([finding()], repo, llm)
    assert not llm.seen


@pytest.mark.anyio
async def test_retries_when_overloaded_and_counts_it(phone, monkeypatch):
    tries = []

    async def flaky(self, request, stream=False):
        tries.append(1)
        if len(tries) < 3:
            raise errors.ServerError(503, {"error": {"message": "busy"}})
        yield "answer"

    monkeypatch.setattr(crew.Gemini, "generate_content_async", flaky)
    monkeypatch.setattr(crew, "WAITS", (0, 0, 0))
    llm = crew.PatientGemini(model="x")
    assert [r async for r in llm.generate_content_async(LlmRequest())] == ["answer"]
    assert len(tries) == 3 and guard.count_call() == 3  # two retries, plus this call

    monkeypatch.setattr(guard, "LIMIT", 3)
    tries.clear()
    with pytest.raises(guard.Blocked):
        [r async for r in llm.generate_content_async(LlmRequest())]


@pytest.mark.anyio
async def test_gives_up_on_a_silent_call(phone, monkeypatch):
    tries = []

    async def silent(self, request, stream=False):
        tries.append(1)
        if len(tries) != 2:
            await asyncio.sleep(60)
        yield "answer"

    monkeypatch.setattr(crew.Gemini, "generate_content_async", silent)
    monkeypatch.setattr(crew, "WAITS", (0,))
    monkeypatch.setattr(crew, "PATIENCE", 0.05)
    llm = crew.PatientGemini(model="x")
    assert [r async for r in llm.generate_content_async(LlmRequest())] == ["answer"]
    assert len(tries) == 2 and guard.count_call() == 2  # the retry, plus this call
    with pytest.raises(TimeoutError, match="did not answer"):  # tries 3 and 4 stay silent
        [r async for r in llm.generate_content_async(LlmRequest())]


def limit(quota):
    return errors.ClientError(429, {"error": {"status": "RESOURCE_EXHAUSTED", "message": "slow down", "details": [
        {"violations": [{"quotaId": f"GenerateRequests{quota}PerProjectPerModel-FreeTier"}]}]}})


@pytest.mark.anyio
async def test_waits_for_the_minute_limit_but_not_the_daily_one(phone, monkeypatch):
    problems = [limit("PerMinute"), None, limit("PerDay")]

    async def limited(self, request, stream=False):
        if problem := problems.pop(0):
            raise problem
        yield "answer"

    monkeypatch.setattr(crew.Gemini, "generate_content_async", limited)
    monkeypatch.setattr(crew, "MINUTE", 0)
    llm = crew.PatientGemini(model="x")
    assert [r async for r in llm.generate_content_async(LlmRequest())] == ["answer"]
    with pytest.raises(errors.ClientError, match="PerDay"):
        [r async for r in llm.generate_content_async(LlmRequest())]
    assert problems == [] and guard.count_call() == 2  # only the minute limit was tried again


@pytest.mark.anyio
async def test_backup_model_takes_over_and_is_named(phone, repo, monkeypatch):
    asked, replies = [], [("search_code", {"text": "yaml.load"}),
                          {"verdicts": [{"id": "GHSA-a", "verdict": "not_used", "reason": "r"}]}, {"notes": []}]
    source = Fake(replies=replies)

    async def answer(self, request, stream=False):
        asked.append(request.model)
        if request.model == "light" and len(asked) > 1:  # runs out after the first answer
            raise limit("PerDay")
        async for r in source.generate_content_async(request):
            yield r

    monkeypatch.setattr(crew.Gemini, "generate_content_async", answer)
    [r] = await crew.run([finding()], repo, crew.PatientGemini(model="light", backup="big"))
    assert asked == ["light", "light", "big", "big"]  # it doesn't go back
    assert r.model == "light, big" and guard.count_call() == 5  # three agents' calls, the change, and this one


@pytest.mark.anyio
async def test_backup_is_not_used_for_a_bad_key_or_our_own_limit(phone, monkeypatch):
    asked = []

    async def refuse(self, request, stream=False):
        asked.append(self.model)
        raise errors.ClientError(403, {"error": {"message": "bad key"}}) if len(asked) == 1 else limit("PerDay")
        yield

    monkeypatch.setattr(crew.Gemini, "generate_content_async", refuse)
    with pytest.raises(errors.ClientError, match="bad key"):
        [r async for r in crew.PatientGemini(model="light", backup="big").generate_content_async(LlmRequest())]
    monkeypatch.setattr(guard, "LIMIT", 0)
    with pytest.raises(guard.Blocked):
        [r async for r in crew.PatientGemini(model="light", backup="big").generate_content_async(LlmRequest())]
    assert asked == ["light", "light"]


def verdict(**kw):
    return crew.Verdict(**{"id": "GHSA-a", "verdict": "used", "reason": "r", "file": "app.py", "line": 3, **kw})


def test_agent_cannot_invent_evidence_or_hide_attacks(repo):
    assert crew.judge(finding(), verdict(line=99), repo).verdict == "unclear"
    assert crew.judge(finding(), verdict(file="prod.env", line=1), repo).verdict == "unclear"
    assert crew.judge(finding(), verdict(verdict="not_used"), repo).priority == "later"
    assert crew.judge(finding(exploited=True), verdict(verdict="not_used"), repo).priority == "now"


def test_not_used_is_not_believed_for_indirect_packages(repo):
    r = crew.judge(finding(via=["a", "b", "c", "d"]), verdict(verdict="not_used", reason="not present"), repo)
    assert (r.verdict, r.priority) == ("unclear", "soon") and "a, b, c and 1 more" in r.reason
    assert crew.judge(finding(via=["a"]), verdict(), repo).verdict == "used"
    assert crew.judge(finding(via=["a"], exploited=True), verdict(verdict="not_used"), repo).priority == "now"


def test_report(repo, capsys):
    cli.show(crew.judge(finding(via=["a"], dev=True, summary="bad\x1b[2J"), verdict(verdict="not_used"), repo), "GHSA-a-1", "/my/repo")
    out = capsys.readouterr().out
    assert "[SOON] pyyaml 5.3 -> 5.4  GHSA-a-1" in out and "In /my/repo" in out and "Installed: by a, only for development" in out and "\x1b" not in out


def test_same_vulnerability_in_two_projects_has_two_ids():
    ids = {cli.proposal_id("/a", finding()), cli.proposal_id("/b", finding()), cli.proposal_id("/a", finding(version="5.2"))}
    assert len(ids) == 3 and cli.proposal_id("/a", finding()) in ids


def test_tools_stay_inside_and_away_from_secrets(repo):
    assert repo.files == ["app.py"]
    for name in ("prod.env", "outside", "../../etc/passwd", "/etc/passwd"):
        assert "error" in repo.read_file(name)
    assert repo.search_code("hunter2") == {"hits": []}
