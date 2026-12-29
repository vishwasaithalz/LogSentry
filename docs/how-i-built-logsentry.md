# How I built a Windows Event Log analyzer with zero runtime dependencies

Windows Event Viewer is useful, but comparing exported events can quickly become repetitive. I wanted a small tool that could answer practical questions: which event IDs occur most often, which providers dominate a file, and whether authentication failures deserve a closer look. LogSentry started with that narrow problem. The goal was a local review workflow that runs without uploading logs or installing a collection of runtime packages.

The first decision was to separate parsing from interpretation. Exported records arrive as JSON or CSV, and field names vary. The parser maps familiar aliases into a shared representation containing an event ID, timestamp, provider, level and message. CSV uses the standard library reader with an in-memory stream, preserving quoted newlines inside messages. JSON accepts individual records, lists and common wrapper objects. Invalid inputs produce useful errors instead of misleading empty reports.

Next came filtering. Event ID, level, provider and timestamp filters reduce the material before aggregation. Timestamp handling accepts ISO dates and normalizes timezone-aware comparisons. Summaries count levels and rank event IDs and providers. Those counts describe the supplied records; they do not establish whether a machine was compromised. That boundary matters because an unfamiliar event can be normal in one environment and important in another.

Investigation is a separate layer. Configurable authentication-failure thresholds and time windows identify patterns worth reviewing, alongside account lockouts. These are triage findings rather than automatic verdicts. Keeping the rules outside the parser makes it easier to test malformed records, time boundaries and configuration errors without coupling every change to the command-line interface. Small sample datasets make those tests reproducible without exposing real account or host information.

The report path follows the same principle. JSON supports downstream inspection, CSV exports filtered events, and self-contained HTML provides a readable handoff. Every event field is escaped before entering HTML. The document loads no external scripts or assets. A browser can print it to PDF, avoiding a PDF-rendering dependency in the application. Reports still contain potentially sensitive operational data, so local generation does not remove the need for careful sharing and storage.

Live monitoring adds a deliberately limited Windows adapter. It calls the built-in wevtutil utility using an argument list, starts at the current record cursor, and polls for newer records. A bounded buffer prevents unlimited memory growth. Full query batches are drained promptly, while a detected record-counter reset stops with an explicit error. Polling is not a durable event subscription: a cleared or rapidly overwritten channel can lose records between queries. That limitation belongs in the documentation.

Packaging uses a pyproject.toml entry point so an editable installation exposes the logsentry command. Unit tests cover normalization, filtering, investigation and report output. Mocked Windows queries exercise cursor handling on other operating systems, but native Windows smoke testing remains a separate requirement. Bandit belongs to the development toolchain, not the runtime. The result is intentionally small: a review aid with visible boundaries, useful output and tests that explain what it actually guarantees.

Source: https://github.com/vishwasaithalz/LogSentry
Demo: https://logsentry-workbench.vercel.app/

Editorial status: repository article draft prepared with AI assistance; not yet submitted to external communities.
