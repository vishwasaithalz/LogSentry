"""Portable, escaped HTML reports using only the standard library."""

import json
from html import escape


def render_html(report):
    """Render untrusted event fields as text, with no external assets or scripts."""
    def text(value):
        return escape(str(value), quote=True)

    rows = "".join(
        "<tr>" + "".join("<td>" + text(event.get(key, "")) + "</td>"
                          for key in ("timestamp", "event_id", "level", "provider", "message")) + "</tr>"
        for event in report["events"]
    )
    findings = text(json.dumps(report.get("investigation", {}), indent=2))
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>LogSentry event report</title><style>
body{font:16px system-ui;color:#172334;margin:2rem auto;padding:0 1rem;max-width:1100px}
h1{color:#08665c}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd3da;padding:.6rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.scroll{overflow:auto}pre{white-space:pre-wrap;overflow-wrap:anywhere}footer{margin-top:2rem} @media print{body{margin:0}thead{display:table-header-group}tr{break-inside:avoid}}
</style></head><body><h1>LogSentry event report</h1>""" + (
        f"<p>{text(report['scope'])}</p><p><strong>{report['total_events']} events</strong></p>"
        f"<h2>Levels</h2><pre>{text(json.dumps(report['levels'], indent=2))}</pre>"
        f"<h2>Investigation</h2><pre>{findings}</pre>"
        "<h2>Events</h2><div class='scroll'><table><thead><tr><th>Time</th><th>ID</th><th>Level</th><th>Provider</th><th>Message</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
        "<footer>Triage aid only. Validate findings in the original system context. "
        "Reports may contain sensitive event data. Use your browser's Print / Save as PDF for a PDF copy.</footer></body></html>\n"
    )
