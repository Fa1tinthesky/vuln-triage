# What if it breaks?

Something will. This is what limits the damage, and what doesn't.

| If this happens | This limits it | Still open |
| --- | --- | --- |
| The AI is wrong | Evidence must be a line that exists. Attacked vulnerabilities stay on top. A person approves every fix. | It can still misjudge code that exists. |
| The code contains instructions for the AI | The agents can only search and read. They have no tool to change, run or send anything. One evaluation case tests this. | One case is not proof. A cleverer text may lead to a wrong verdict. |
| The scanned project tries to run its own program | Its git hooks, `.npmrc` and `.venv` are ignored. Git settings that aren't known to be harmless, npm packages from git (also in workspaces and overrides), and links to other files are refused. uv's cache stays in a temporary folder. Git, uv and npm never get the AI key. Tests cover these. | git, uv and npm still read the project's other files, outside a sandbox. Use Docker for code you don't trust. |
| The code contains secrets | Files that look like secrets (`.env`, private keys, `.npmrc`, Terraform state and others) are never read. Only files tracked by git are, and a link to another file is refused. | A password written in a normal code file would be sent to Google. |
| A package name or version contains hidden characters | They are removed before anything is printed, so they can't change what the terminal shows. | |
| Someone else uses this computer | The folder with the findings can only be opened by you. | |
| The AI key leaks | It is only read from the environment and never written to disk or logs. The first use each day alerts your phone. | Use of the key outside this tool is not seen. Revoke it at Google. |
| Something loops and uses up calls | 40 calls a day, counted across all runs, then it stops and alerts. | |
| The phone alert can't be sent | The AI stays off. | |
| The AI model is down or out of calls | It tries again, then switches to a second model. The report names the model. | Both are from Google, so if Google is down, only `scan` works. |
| A vulnerability database is down | The scan stops with an error. It never shows a partial list as complete. | |
| A fix breaks the project | It is a commit on its own branch, made in a temporary copy. Nothing is pushed. | Run the project's tests before merging. |
| A fixed package is itself malicious | Install scripts don't run while updating. | The new version is not inspected. |
| Someone edits the audit log | | It is a plain file. Send it to a SIEM to protect it. |
