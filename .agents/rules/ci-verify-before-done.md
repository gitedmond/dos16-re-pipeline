---
trigger: always_on
---
# Verify CI Pipeline Before Completing a Task

After pushing any commit to GitHub in this repository:
1. Do not report the task as complete until the triggered GitHub Actions workflow run finishes.
2. Watch the run via `gh run watch <run-id> --exit-status` (run asynchronously and wait for completion).
3. If any job fails (Ubuntu, Windows, `--no-emu`, or `ghidra-headless`), immediately inspect the failing job logs with `gh run view <run-id> --job <job-id> --log`, fix the root cause, test locally, commit, push, and re-watch until all jobs pass.
4. Only tell the user you are done once the latest pushed commit has a green CI run across all jobs (or report an explicit external blocker if one prevents CI from passing).
