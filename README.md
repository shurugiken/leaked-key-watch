# Leaked key watch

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

## Limits

This is a snapshot check of public default branches and current public gists. It does not inspect commit history, private repositories, gist revisions or unlisted website assets. It does not validate a detected key with its provider. Pattern coverage is deliberately small and can miss credentials or flag examples. Responses are capped at 2 MiB; listings stop after 20 pages. Truncated or failed sources produce partial coverage. There is no saved baseline or alert deduplication, so daily matches repeat. No live-account or Telegram delivery claim is made by the offline tests.
