# vuln-triage

Most vulnerability scanners give you a long list. This one asks three AI agents which entries matter in *your* code,
then waits for a person to approve each fix.

1. **Scan** (no AI): reads `uv.lock`, `requirements.txt` or `package-lock.json` and looks every package up in
   [OSV](https://osv.dev), CISA's list of vulnerabilities used in real attacks, and FIRST's EPSS attack forecast.
2. **Triage agent** chooses which 4 findings get a closer look. With 4 or fewer, all of them do and this step is skipped.
3. **Investigate agent** searches the code for the vulnerable part and must point at the line that uses it.
4. **Fix agent** writes the pull request title and what the update could break.
5. **You** approve or reject. An approved fix is committed to its own branch. Nothing is ever pushed.

Built with Google ADK (`Workflow`) and Gemini.

## Run it

```
uv sync
uv run vuln-triage scan ~/some/repo      # no AI, no key
uv run vuln-triage alerts                # phone alerts, needed before any AI call
export GEMINI_API_KEY=...
uv run vuln-triage triage ~/some/repo
uv run vuln-triage approve GHSA-...   # the full id that triage printed
```

Triage sends parts of your source code to Google. Files that look like secrets are left out, but don't use it on code
you may not share.

## What the agents can't do

- **Invent a finding or a version.** Both come from the databases.
- **Invent evidence.** If the line they point at doesn't exist, the verdict becomes "unclear".
- **Lose a finding.** Places the triage agent leaves empty go to the riskiest findings, and the report says how many
  were not looked at.
- **Dismiss an indirect package.** They only see your code, so when another package installed the vulnerable one, "not
  used" becomes "unclear" and the report names that package.
- **Hide an attack.** A vulnerability used in real attacks stays top priority whatever they say.
- **Read secrets or leave the repo.** Their two tools only read files tracked by git.
- **Change anything.** They have no tool for it.
- **Run up a bill.** The first AI call of each day sends a phone alert, and 40 calls a day is the limit
  (`VT_DAILY_LIMIT`). If the alert can't be sent, the call isn't made.

If the AI model is down or out of free calls, a second one takes over (`VT_BACKUP_MODEL`), and the report says which model
judged. [THREATS.md](THREATS.md) lists what limits the damage when something breaks, and what is still open.
[INCIDENTS.md](INCIDENTS.md) tells what already went wrong and which test keeps it from coming back.

Every step is written to `~/.local/state/vuln-triage/audit.jsonl` with Elastic Common Schema names, ready for a SIEM.

## Tests

```
uv run python -m pytest       # fake AI, free
uv run python eval/run.py     # real AI: 7 repos with known answers, one with a prompt injection
```

## Results

Small repos with known answers, one run each on 2026-12-27 with `gemini-3.5-flash-lite`:

| | Right |
| --- | --- |
| Treating every finding as a real problem | 3 of 7 |
| Agents, first version | 4 of 6 |
| Agents, now | 7 of 7, including a prompt injection |

In the first version the triage agent sometimes returned an empty list, and two findings disappeared without a word.
The code now makes that impossible. The seventh case, a package that another package installed, was added after a test on
a real project. Seven cases are a check, not proof, and because each has one finding they don't test the triage agent.

## Limits

- Only lockfiles at the top of the repo, and only pinned versions. Other lockfiles, such as `yarn.lock`, get a warning.
- `requirements.txt` doesn't say which package brought another one in, so indirect ones there look direct.
- The checks stop made-up evidence, not bad judgement: an agent can still be wrong about code that exists.
- An npm package held back by another one has to be updated by hand.
