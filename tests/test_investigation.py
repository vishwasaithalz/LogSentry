import unittest
from logsentry.investigation import investigate, _timestamp
from datetime import datetime, timezone

class InvestigationTests(unittest.TestCase):
    def test_burst_and_lockout(self):
        events=[{"event_id":4625,"timestamp":f"2026-01-01T00:0{i}:00Z"} for i in range(5)]
        events.append({"event_id":4740,"timestamp":"2026-01-01T00:06:00Z"})
        result=investigate(events)
        self.assertEqual(result["event_ids"]["4625"],5)
        self.assertEqual([x["type"] for x in result["findings"]],["authentication_failure_burst","account_lockouts"])
    def test_invalid_dates_are_skipped(self):
        result=investigate([{"event_id":"4625","timestamp":"bad"}])
        self.assertEqual(result["event_count"],1)
        self.assertFalse(result["findings"])
    def test_bad_threshold(self):
        with self.assertRaises(ValueError):
            investigate([],failure_threshold=0)


    def test_missing_and_invalid_ids_do_not_break_valid_findings(self):
        events = [{"event_id": "unknown"}, {"timestamp": "bad"},
                  {"event_id": 4740, "timestamp": "2026-01-01T00:00:00Z"}]
        result = investigate(events)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["event_ids"], {"4740": 1})
        self.assertEqual(result["findings"][0]["count"], 1)

    def test_naive_and_offset_times_normalize_to_same_utc(self):
        expected = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        for timestamp in ("2026-01-01T00:00:00", " 2026-01-01T00:00:00Z ",
                          "2026-01-01T05:30:00+05:30"):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(_timestamp({"timestamp": timestamp}), expected)

    def test_invalid_window_and_threshold_values(self):
        for invalid in (0, -1, True, 1.5, "15", None):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    investigate([], window_minutes=invalid)
                with self.assertRaises(ValueError):
                    investigate([], failure_threshold=invalid)

if __name__=="__main__":
    unittest.main()
