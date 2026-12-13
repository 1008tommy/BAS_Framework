"""Ensure the comparison CSV joins by ability ID and preserves Wazuh fields."""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from merge_results import S1_COLUMNS, mark_s1_not_collected, merge_run_csv


class MergeResultsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run = Path(self.temporary.name)
        (self.run / "results").mkdir()
        (self.run / "run-metadata.json").write_text(json.dumps({
            "operation_id": "op-1", "windows_host": "NASHUA"}), encoding="utf-8")
        self.csv_path = self.run / "results" / "results.csv"
        self.original = "link_id,host,outcome\none,NASHUA,detected_labelled\ntwo,NASHUA,telemetry_only\n"
        self.csv_path.write_text(self.original, encoding="utf-8")
        self.correlation = {
            "operation_id": "op-1", "windows_host": "NASHUA",
            "s1_explore_collection_status": "success",
            "s1_explore_coverage_status": "no_known_threat_stories",
            "s1_agent_observation_at_collection": "found",
            "new_threat_count": 0, "window_finalized": True,
            "results": [
                {"link_id": "two", "s1_assessment": "not_assessable",
                 "matched_event_count": 0, "matched_indicator_count": 0},
                {"link_id": "one", "s1_assessment": "s1_specific_indicator_observed",
                 "matched_event_count": 2, "matched_indicator_count": 1,
                 "command_evidence_status": "matched",
                 "matched_command_process_count": 1,
                 "matched_command_process_event_ids": ["process-1"],
                 "best_command_similarity": 0.94,
                 "matched_specific_indicators": ["Service Create"],
                 "matched_specific_indicator_event_ids": ["indicator-1"],
                 "matched_events": [{"event_id": "process-1"}, {"event_id": "indicator-1"}]},
            ],
        }

    def rows(self):
        with self.csv_path.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            return reader.fieldnames, list(reader)

    def test_join_is_by_link_id_and_refresh_is_idempotent(self):
        merge_run_csv(self.run, self.correlation)
        header, rows = self.rows()
        self.assertEqual(rows[0]["outcome"], "detected_labelled")
        self.assertEqual(rows[0]["s1_assessment"], "s1_specific_indicator_observed")
        self.assertEqual(rows[0]["s1_evidence_event_ids"], "process-1; indicator-1")
        self.assertEqual(rows[0]["s1_command_evidence_status"], "matched")
        self.assertEqual(rows[0]["s1_matched_command_process_event_ids"], "process-1")
        self.assertEqual(rows[0]["s1_best_command_similarity"], "0.94")
        self.assertEqual(rows[1]["s1_assessment"], "not_assessable")
        self.assertEqual(rows[1]["s1_explore_coverage_status"], "no_known_threat_stories")
        self.assertFalse((self.run / "results" / "results.wazuh-only.csv").exists())
        self.correlation["results"][1]["s1_assessment"] = "s1_process_observed"
        merge_run_csv(self.run, self.correlation)
        header, rows = self.rows()
        self.assertEqual(rows[0]["s1_assessment"], "s1_process_observed")
        self.assertEqual(sum(field == "s1_assessment" for field in header), 1)
        self.assertTrue(all(field in header for field in S1_COLUMNS))

    def test_mismatched_links_do_not_touch_existing_csv(self):
        self.correlation["results"][0]["link_id"] = "another"
        with self.assertRaisesRegex(ValueError, "link IDs differ"):
            merge_run_csv(self.run, self.correlation)
        self.assertEqual(self.csv_path.read_text(), self.original)
        self.assertFalse((self.run / "results" / "results.wazuh-only.csv").exists())

    def test_offline_s1_is_explicit_and_can_later_be_replaced(self):
        mark_s1_not_collected(self.run, "skipped_unreachable")
        _, rows = self.rows()
        self.assertTrue(all(row["s1_assessment"] == "not_collected" for row in rows))
        self.assertTrue(all(row["s1_command_evidence_status"] == "not_collected" for row in rows))
        self.assertTrue(all(row["s1_explore_collection_status"] == "skipped_unreachable"
                            for row in rows))
        merge_run_csv(self.run, self.correlation)
        _, rows = self.rows()
        self.assertEqual(rows[0]["s1_assessment"], "s1_specific_indicator_observed")


if __name__ == "__main__":
    unittest.main()
