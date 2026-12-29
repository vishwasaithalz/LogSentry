# Live review and portable reports

LogSentry exists for the small, local review between opening Event Viewer and deploying a full monitoring platform. It normalizes exported JSON or CSV, filters events, and identifies configured authentication patterns without a runtime dependency or cloud upload. Findings are triage signals that still need context.

```powershell
python -m pip install -e .
logsentry samples/security-events.json --investigate
logsentry samples/security-events.json --report review.html
logsentry samples/security-events.json --format csv --output events.csv
logsentry --watch --channel System --report live.html
logsentry --watch --channel Security --investigate --max-events 5000
```

Open the HTML locally. Browser Print / Save as PDF creates a PDF without adding a renderer dependency. Event text is HTML-escaped; the report loads no scripts or external assets. CSV export prefixes formula-like values with an apostrophe for spreadsheet safety. Reports can contain sensitive usernames, hostnames and messages. Keep them in an appropriate local location.

`--watch` requires Windows and permission to read the channel. It uses the native `wevtutil.exe`, begins at the current tail, and polls every two seconds. It does not collect historical records at startup. Use `--poll-interval` to change the interval. Ctrl+C exits cleanly. There is no installed service or automatic startup.

Queries return at most 256 records in ascending record-ID order. Full batches are drained immediately. A bounded rolling buffer retains at most `--max-events` records; report counts and authentication findings cover that buffer, not an all-time total. A detected record-ID reset stops monitoring with an error. Clearing or rapidly overwriting a busy log can lose events between polls: this is a review tool, not a durable event subscription or SIEM.

The watch adapter maps Windows numeric levels into names. EventData values are included as plain text; localized rendered message templates are not reconstructed. JSON/CSV import and browser-workbench behavior remain separate from live collection. The browser workbench cannot subscribe to local Windows logs.

Architecture: `analyzer.py` handles import, normalization and filtering; `investigation.py` evaluates authentication patterns; `watch.py` collects new local records; `report.py` renders HTML; `cli.py` coordinates output. Windows querying is isolated behind a callable so cursor behavior can be tested without Windows.

Development: `make test`, `make lint` (install `bandit==1.9.4` first), and `make run`. CI flags medium/high Bandit findings. Local tests exercise escaped HTML, CLI exports, filtering, bounded retention and record resets. A native Windows smoke check remains required before treating live monitoring as operationally verified.
