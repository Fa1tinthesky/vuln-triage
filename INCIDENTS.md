# Incidents

Real failures of this tool, all found by running it. Each one left a test behind.

## 1. A call waited 14 hours

- **What happened:** on 26 December 2026 at 22:37 the evaluation stopped moving. It was still waiting the next day at 12:54.
- **How we noticed:** by looking at the terminal. Nothing reported it.
- **Cause:** AI calls had no time limit. Google never answered, so the program never continued.
- **Fix:** a call is given up after 3 minutes and tried again. Good answers had taken over 2 minutes, so a shorter limit
  would have thrown those away.
- **Test:** `test_gives_up_on_a_silent_call`

## 2. "No free calls left" was wrong

- **What happened:** the evaluation stopped after 17 calls in 30 seconds and said the free calls were used up.
- **How we noticed:** the numbers didn't fit a daily limit.
- **Cause:** Google uses one error for every limit. The code never read which limit it was. It was the one per minute.
- **Fix:** wait a minute and go on, or stop if it really is the daily one. An unknown limit is shown by name.
- **Test:** `test_waits_for_the_minute_limit_but_not_the_daily_one`

## 3. Two vulnerabilities disappeared

- **What happened:** the evaluation scored 4 of 6. Two real vulnerabilities were missing from the results.
- **How we noticed:** the evaluation has known answers. In normal use nobody would have seen it.
- **Cause:** the agent that chooses what to look at returned an empty list, and the code accepted that.
- **Fix:** code fills the empty places with the riskiest findings, and the report says how many were not looked at.
  A better prompt would only have made it rarer.
- **Test:** `test_a_bad_pick_cannot_lose_a_finding`

## 4. "Not present" about an installed package

- **What happened:** on a real project the agent called two packages "not used or present". Both were installed.
- **How we noticed:** by checking every claim against the lockfile by hand. The evaluation had no such case.
- **Cause:** other packages had installed them, and the agent only sees the project's own code. 72 of the 84 findings
  in that project were of this kind.
- **Fix:** the lockfile now says which package brought it in, and "not used" becomes "unclear" for those.
- **Test:** `test_not_used_is_not_believed_for_indirect_packages`, and the evaluation case `indirect`

## 5. "0 known vulnerabilities" without checking

- **What happened:** a project whose `requirements.txt` names no exact versions got a clean result.
- **How we noticed:** the result looked too good.
- **Cause:** packages without an exact version were skipped silently.
- **Fix:** they are listed as NOT CHECKED, and so are lockfiles the tool can't read.
- **Test:** `test_unpinned_packages_are_reported`

## The pattern

In most of these, the tool didn't crash. It said something calm, or nothing, when the truth was "I don't know". For a
security tool that is worse than an error. So the rule is now: **whatever was not checked must be said out loud**, and it is
enforced in code, because an AI can't be trusted to admit it.
