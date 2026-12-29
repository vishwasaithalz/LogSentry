import contextlib
import csv
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from logsentry.analyzer import summarize
from logsentry.cli import main
from logsentry.report import render_html
from logsentry.watch import parse_xml, watch_batches


class ReportWatchTests(unittest.TestCase):
    def test_html_escapes_event_fields(self):
        html = render_html(summarize([{"provider": "<script>alert(1)</script>", "message": "<img src=x onerror=alert(1)>"}]))
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Content-Security-Policy", html)

    def test_cli_writes_html_and_rejects_input_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "events.json", Path(tmp) / "report.html"
            source.write_text('[{"event_id":4625}]')
            with patch("sys.argv", ["logsentry", str(source), "--report", str(target)]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(), 0)
            self.assertIn("4625", target.read_text())
            with patch("sys.argv", ["logsentry", str(source), "--report", str(source)]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main()
            self.assertEqual(source.read_text(), '[{"event_id":4625}]')

    def test_csv_preserves_multiline_messages(self):
        with patch("sys.argv", ["logsentry", "samples/security-events.json", "--format", "csv"]), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(), 0)
        rows = list(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["event_id"], "4624")

    def test_csv_neutralizes_formula_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.json"
            path.write_text('[{"message":"=1+1", "event_id":1}]')
            with patch("sys.argv", ["logsentry", str(path), "--format", "csv"]), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(), 0)
            self.assertEqual(list(csv.DictReader(io.StringIO(output.getvalue())))[0]["message"], "'=1+1")

    def test_full_batches_drain_without_sleep(self):
        calls = [0]
        def query(channel, after=None, newest=False):
            if newest:
                calls[0] += 1
                return [{"record_id": 0 if calls[0] == 1 else 512}]
            return [{"record_id": i} for i in range(after + 1, after + 257)]
        sleep = unittest.mock.Mock()
        stream = watch_batches("System", query=query, sleep=sleep)
        self.assertEqual(len(next(stream)), 256)
        self.assertEqual(next(stream)[0]["record_id"], 257)
        sleep.assert_not_called()

    def test_poll_cursor_skips_history_and_duplicates(self):
        calls = []
        def query(channel, after=None, newest=False):
            calls.append((after, newest))
            if newest:
                return [{"record_id": 10}]
            return [{"record_id": after}, {"record_id": after + 1}]
        stream = watch_batches("System", query=query, sleep=lambda _: None)
        self.assertEqual(next(stream), [{"record_id": 11}])
        # The cursor is newer than the fake newest query, so reset is detected.
        with self.assertRaisesRegex(ValueError, "reset"):
            next(stream)
        self.assertIn((10, False), calls)

    def test_xml_normalization(self):
        xml = '<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Test"/><EventID>4625</EventID><Level>3</Level><TimeCreated SystemTime="2026-12-29T12:00:00Z"/><EventRecordID>12</EventRecordID></System><EventData><Data Name="User">sample</Data></EventData></Event></Events>'
        event = parse_xml(xml)[0]
        self.assertEqual(event["level"], "Warning")
        self.assertEqual(event["record_id"], 12)
        self.assertEqual(event["message"], "User=sample")
        with self.assertRaises(ValueError):
            parse_xml('<!DOCTYPE x><Events/>')

    def test_watch_retains_only_requested_buffer(self):
        batches = [[{"event_id": 1}], [{"event_id": 2}], [{"event_id": 3}]]
        with patch("sys.argv", ["logsentry", "--watch", "--max-events", "2", "--format", "json"]), patch("logsentry.cli.watch_batches", return_value=iter(batches)), patch("logsentry.cli.emit_report", return_value=0) as emit, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(), 0)
        self.assertEqual(emit.call_args.args[0]["events"], [{"event_id": 2}, {"event_id": 3}])

    def test_watch_rejects_invalid_intervals(self):
        for interval in ("0", "-1", "nan", "inf"):
            with self.subTest(interval=interval), patch("sys.argv", ["logsentry", "--watch", "--poll-interval", interval]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main()
