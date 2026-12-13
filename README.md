# Leaked key watch

## What it does

Scan the current public files of a GitHub account and its public gists, plus pages you list, for recognizable credential patterns. Findings contain a rule name and a source number, with the value replaced by `[REDACTED]`.

A small daily check can catch an accidental credential copy before it stays unnoticed. This tool reports findings and coverage gaps; it does not revoke keys or change the scanned sources.

## Quick start

Requires Python 3.11 or later. The scanner uses the Python standard library.

```sh
python examples/demo.py
python watch.py --account your-github-user --site https://example.com/
```

The first command uses invented responses and never opens a network connection. The second performs live GET requests against the account you name and the exact page you list. Repeat `--site` to add pages. Redirects are refused.

For a daily run, add the command to your own scheduler. This cron example runs at 06:00 in the scheduler's time zone:

```cron
0 6 * * * cd ~/projects/leaked-key-watch && python3 watch.py --account your-github-user --site https://example.com/
```

Exit codes: 0 means a completed scan without matches, 1 means matches, and 2 means incomplete coverage or an error. A completed scan means the configured snapshot was read, not that all credentials are safe.

## Example output

The output below was captured from `python examples/demo.py`. It is also in [examples/output.txt](examples/output.txt).

```text
{"status": "complete", "findings": [{"source": "site:1", "rule": "github-token", "value": "[REDACTED]"}], "issues": [], "requests": [{"method": "GET", "url": "github-api"}, {"method": "GET", "url": "github-api"}, {"method": "GET", "url": "configured-site"}]}
```

## How it works

The scanner pages through the public repository list and reads each default branch tree. It reads text blobs through the GitHub API, then checks the public gist contents. Each configured page is read once. Pattern checks normalize percent escapes and Unicode escapes before matching. Binary blobs are skipped.

The `Reader` interface only issues GET requests. The notifier is a separate `send(report)` interface. `ConsoleNotifier` prints JSON. `TelegramNotifier` is optional and sends a summary count using POST only when `--notifier telegram` is selected. It reads `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` from the environment. Fixture mode refuses this notifier. It never sends detected credentials. An optional `GITHUB_TOKEN` environment variable authenticates API reads; it is never used for writes.

The scanner never prints response bodies, exception details or untrusted paths. Request records use source labels to avoid carrying credentials from URLs into alerts. Source numbers refer to enumeration order in that run.

## Tests

```sh
python -m unittest discover -s tests -v
```

CI runs the same tests through pytest. Test fixtures construct fake credentials at runtime. Each test invokes the CLI as a process and parses its JSON.

## Current limitations

- It checks what is public right now: default branches, current gists and the pages you list. Commit history, gist revisions, private repos and unlisted files are skipped.
- There is no saved baseline, so the same finding comes back every day.
- The pattern list is small. It can miss a credential or flag an example, and it never tests whether a key works.
- Responses stop at 2 MiB and listings at 20 pages. Anything cut off is reported as partial coverage.
- If one file in a repo fails to load, the rest of that repo is skipped and the report says the scan was incomplete.
- The tests run on sample data. They do not prove coverage of a live account or delivery to Telegram.

## What's next

- Keep scanning a repo after one file fails, and count the files that were missed.
- Remember past findings so the daily report only shows new ones.
