"""Command-line interface for LogSentry."""

import argparse
import csv
import io
import json
import sys
import math
import re
from collections import deque
from pathlib import Path

from .analyzer import filter_events, parse_events, summarize
from .investigation import investigate
from .report import render_html
from .watch import watch_batches


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Analyze an exported JSON or CSV event file locally. No network access is used.",
    )
    parser.add_argument("file", nargs="?", help="Path to exported JSON or CSV event data")
    parser.add_argument("--event-id", help="Keep only this event ID")
    parser.add_argument("--level", help="Filter by level, e.g. Warning or Error")
    parser.add_argument("--provider", help="Case-insensitive provider substring")
    parser.add_argument("--since", help="ISO-8601 timestamp lower bound")
    parser.add_argument("--investigate", action="store_true", help="Add authentication failure and lockout triage")
    parser.add_argument("--failure-threshold", type=int, default=5, help="Failures required to flag a burst (default: 5)")
    parser.add_argument("--window-minutes", type=int, default=15, help="Failure-burst window in minutes (default: 15)")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    parser.add_argument("--output", help="Write the report to this path instead of stdout")
    parser.add_argument("--report", metavar="HTML", help="Write a self-contained HTML report (print to PDF in your browser)")
    parser.add_argument("--watch", action="store_true", help="Poll new events from a local Windows Event Log")
    parser.add_argument("--channel", default="System", help="Windows channel to watch (default: System)")
    parser.add_argument("--poll-interval", type=float, default=2, help="Seconds between polls (default: 2)")
    parser.add_argument("--max-events", type=int, default=5000, help="Rolling watch buffer limit (default: 5000)")
    args = parser.parse_args()
    if args.watch == bool(args.file):
        parser.error("provide an input file OR --watch")
    if args.report and args.output:
        parser.error("--report and --output cannot be combined")
    if args.file and args.report and Path(args.file).resolve() == Path(args.report).expanduser().resolve():
        parser.error("report must not overwrite the input file")
    if not math.isfinite(args.poll_interval) or args.poll_interval <= 0 or args.max_events < 1:
        parser.error("poll interval and max events must be positive and finite")
    if args.watch:
        return run_watch(args)

    try:
        if args.failure_threshold < 1 or args.window_minutes < 1:
            raise ValueError('Failure threshold and window minutes must be positive integers')
        events = parse_events(args.file)
        events = filter_events(events, args.event_id, args.level, args.provider, args.since)
        report = summarize(events)
        if args.investigate:
            report['investigation'] = investigate(events, failure_threshold=args.failure_threshold, window_minutes=args.window_minutes)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return emit_report(report, args)


def emit_report(report, args):
    if args.report:
        output = render_html(report)
    elif args.format == "csv":
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=["timestamp", "event_id", "level", "provider", "computer", "message"], extrasaction="ignore")
        writer.writeheader()
        # Neutralize spreadsheet formula prefixes in exported untrusted text.
        def csv_safe(value):
            text = str(value) if value is not None else ""
            return "'" + text if re.match(r"^\s*[=+@-]|^[\t\r\n]", text) else text
        writer.writerows({key: csv_safe(value) for key, value in event.items()} for event in report["events"])
        output = buffer.getvalue()
    elif args.format == "json":
        output = json.dumps(report, indent=2, default=str) + "\n"
    else:
        lines = [
            "LOGSENTRY | LOCAL EVENT REVIEW",
            "=" * 36,
            f"Events analysed: {report['total_events']}",
            f"Levels: {report['levels'] or 'No matching events'}",
            "Top event IDs:",
        ]
        lines.extend(f"  {item['event_id']}: {item['count']}" for item in report["top_event_ids"])
        lines.append("Top providers:")
        lines.extend(f"  {item['provider']}: {item['count']}" for item in report["top_providers"])
        if args.investigate:
            lines.append("Investigation findings:")
            for finding in report["investigation"]["findings"]:
                lines.append("  {}: review context".format(finding["type"]))
            if not report["investigation"]["findings"]:
                lines.append("  No configured patterns detected; absence is not proof of safety.")
        lines.extend(["", "Triage aid only. Validate findings in the original system context."])
        output = "\n".join(lines) + "\n"

    if args.output or args.report:
        try:
            destination = Path(args.report or args.output).expanduser()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write report: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to: {destination}")
    else:
        sys.stdout.write(output)
    return 0


def run_watch(args):
    try:
        if args.failure_threshold < 1 or args.window_minutes < 1:
            raise ValueError("Failure threshold and window minutes must be positive integers")
        filter_events([], since=args.since)
        events = deque(maxlen=args.max_events)
        print(f"Watching {args.channel}; new events only. Ctrl+C stops. Retaining {args.max_events} events.", file=sys.stderr)
        for batch in watch_batches(args.channel, args.poll_interval):
            if not batch:
                continue
            events.extend(batch)
            selected = filter_events(list(events), args.event_id, args.level, args.provider, args.since)
            report = summarize(selected)
            report["scope"] = f"Local Windows Event Log polling: {args.channel}. Rolling buffer of at most {args.max_events} new events."
            if args.investigate:
                report["investigation"] = investigate(selected, failure_threshold=args.failure_threshold, window_minutes=args.window_minutes)
            result = emit_report(report, args)
            if result:
                return result
        return 0
    except KeyboardInterrupt:
        print("Watch stopped.", file=sys.stderr)
        return 0
    except (ValueError, OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
