"""Validator tests: broken data must be reported precisely, never filed as
fact and never crash ingestion."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from watchtower.validate import check_amounts, check_csv, check_dates, check_json

POUND = "\u00a3"


class DateTests(unittest.TestCase):
    def test_impossible_iso_date(self):
        issues = check_dates("Event on 2026-02-30, save the date.")
        self.assertTrue(any("impossible date" in i for i in issues))

    def test_end_before_start(self):
        text = "DTSTART:20261210T100000Z\nDTEND:20261210T090000Z"
        issues = check_dates(text)
        self.assertTrue(any("ends" in i and "before" in i for i in issues))

    def test_valid_dates_quiet(self):
        self.assertEqual(check_dates("Meeting 2026-12-01, notes filed."), [])


class AmountTests(unittest.TestCase):
    def test_mismatched_total_flagged(self):
        text = f"Subtotal {POUND}67.25\nVAT {POUND}13.45\nTotal {POUND}94.20"
        issues = check_amounts(text)
        self.assertTrue(any("do not add up" in i for i in issues))

    def test_matching_total_quiet(self):
        text = f"Subtotal {POUND}67.25\nVAT {POUND}13.45\nTotal {POUND}80.70"
        self.assertEqual(check_amounts(text), [])


class JsonTests(unittest.TestCase):
    def test_truncated_json_reported_and_recovered(self):
        text = '[{"id": 1, "title": "A"}, {"id": 2, "title": "B"}, {"id": 3, "tit'
        issues = check_json(text)
        self.assertTrue(any("does not parse" in i for i in issues))
        self.assertTrue(any("recovered 2" in i for i in issues))

    def test_duplicate_id_and_bad_year(self):
        text = '[{"id": 7, "year": 2020}, {"id": 7, "year": "20O4"}, {"id": 9, "year": 2031}]'
        issues = check_json(text)
        self.assertTrue(any("duplicate id" in i for i in issues))
        self.assertTrue(any("malformed year" in i for i in issues))
        self.assertTrue(any("future" in i for i in issues))

    def test_clean_json_quiet(self):
        self.assertEqual(check_json('[{"id": 1, "year": 2024}]'), [])


class CsvTests(unittest.TestCase):
    def test_broken_csv(self):
        text = (
            "id,date,amount\n"
            "1,2026-11-01,10.00\n"
            "1,2026-11-02,20.00\n"
            "2,2026-13-01,5.00\n"
            "3,2026-11-03\n"
            "Total,,99.99\n"
        )
        issues = check_csv(text)
        joined = " | ".join(issues)
        self.assertIn("duplicate id", joined)
        self.assertIn("impossible date", joined)
        self.assertIn("field(s)", joined)

    def test_backwards_timestamps(self):
        text = (
            "ts,sensor,temp\n"
            "2026-11-01T10:00:00,A,4.0\n"
            "2026-11-01T09:00:00,A,4.1\n"
        )
        issues = check_csv(text)
        self.assertTrue(any("backwards" in i for i in issues))

    def test_clean_csv_quiet(self):
        text = "id,date,amount\n1,2026-11-01,10.00\n2,2026-11-02,20.00\n"
        self.assertEqual(check_csv(text), [])


if __name__ == "__main__":
    unittest.main()
