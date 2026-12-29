# Learning in public

## Week 1: A report is only useful if its limits are visible

This week I worked on LogSentry's HTML report and Windows polling adapter. The important change was separating event collection from interpretation. Record IDs give polling a cursor, but a bounded buffer means the report is a rolling view. A cleared or rapidly overwritten channel still needs explicit handling and honest documentation.

I also tested report escaping with HTML-like event fields. Logs are input data, not trusted markup. A readable report should not become a script execution surface. The HTML stays self-contained and can be printed to PDF without a new runtime package.

Next: verify the watch adapter on Windows against a real channel, then compare its behavior during a busy event stream and a channel reset. Mocked tests are valuable, but they do not replace that platform check.

Code: https://github.com/vishwasaithalz/LogSentry

## Next weekly topics

1. CyberPlayground: turning a lab into a learning checkpoint with feedback and retries.
2. flagship-api: why a Docker container needs a different listen address.
3. KARMA Engine: distinguishing a prepared plan from an executed workflow.
4. recon-lite: why an educational score cannot prove application security.

Weekly format: one change, one test, one limitation, one next step, and a working source or demo URL. Publish only verified results. Drafts can be prepared weekly; publication requires an available destination account and its current rules.
