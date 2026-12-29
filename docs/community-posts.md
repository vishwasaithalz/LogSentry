# Community submission drafts

External submission status: not posted. Check the destination's current rules and required thread before publishing. Do not cross-post the same promotion into unrelated discussions.

## r/Windows

Title: I built a local Windows Event Log review tool with HTML reports

LogSentry reads exported JSON/CSV and produces filtered summaries and authentication triage findings. I added a Windows polling mode and a self-contained HTML report that can be printed to PDF. Runtime dependencies are zero. It is a learning project and review aid, not a replacement for Event Viewer or a SIEM. The watch adapter has mocked tests; native Windows verification is still pending. I'd particularly value feedback on useful export formats and the limitations of polling.

Source: https://github.com/vishwasaithalz/LogSentry
Browser demo: https://logsentry-workbench.vercel.app/

## r/sysadmin

Title: Feedback request: small local Event Log review CLI

I am working on a small offline review tool for Windows event exports. It filters JSON/CSV, groups IDs/providers, and flags configurable authentication-failure patterns. HTML output is escaped and self-contained. New Windows polling starts at the current tail and uses a bounded buffer; it is not durable collection. What reporting detail would make this useful during a quick local triage, and where would you keep using native tools instead?

Source: https://github.com/vishwasaithalz/LogSentry

## Python community showcase thread

LogSentry is a standard-library Windows event review CLI with JSON/CSV normalization, configurable authentication triage, an installable console entry point and escaped HTML reports. The implementation separates parsing, rules, Windows collection and presentation. Development dependencies include Bandit; runtime dependencies remain empty.

Source: https://github.com/vishwasaithalz/LogSentry

## 30-second personal intro script

Hi, I'm Vishwas. I build security tools and AI automation. Start with LogSentry for local event review, CyberPlayground for hands-on security learning, and AI-Automation-Lab for tested workflows. My focus is making small tools useful, with clear limits and reproducible tests. Try the demos, inspect the code, and tell me what would make them better.

Use your own voice for the personal recording. A screen-only walkthrough can be shared separately. No change to the profile README is required.
