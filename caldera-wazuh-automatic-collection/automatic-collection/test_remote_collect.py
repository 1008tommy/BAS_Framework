"""Regression tests for reading a live Wazuh JSONL archive."""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import remote_collect


START = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
END = datetime(2026, 12, 12, 12, 10, tzinfo=timezone.utc)


def record(second):
    return {"timestamp": f"2026-12-12T12:00:{second:02d}+00:00",
            "agent": {"id": "005"}, "id": str(second)}


class RemoteArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.complete = json.dumps(record(1)).encode() + b"\n"
        self.second = json.dumps(record(2)).encode() + b"\n"
        self.partial = self.second[:-8]
        (self.root / "archives.json").write_bytes(self.complete + self.partial)

    def test_completed_active_line_is_included(self):
        with patch.object(remote_collect, "finish_active_line", return_value=self.second):
            result = remote_collect.collect(self.root, "005", START, END, "archives")
        self.assertEqual(result["collection_status"], "success")
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["incomplete_tail_files"], [])

    def test_unfinished_active_line_remains_partial(self):
        with patch.object(remote_collect, "finish_active_line", side_effect=lambda _stream, raw: raw):
            result = remote_collect.collect(self.root, "005", START, END, "archives")
        self.assertEqual(result["collection_status"], "partial")
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["incomplete_tail_files"], [str(self.root / "archives.json")])


if __name__ == "__main__":
    unittest.main()
