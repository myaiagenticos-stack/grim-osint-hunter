"""Tests for grim_hunter.sites and the bundled sites.json database.

Runnable with both pytest and unittest:
    python3 -m pytest tests/test_sites.py -q
    python3 -m unittest tests.test_sites -v
"""

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from grim_hunter.sites import filter_sites, load_sites, validate_sites


class TestBundledDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sites = load_sites()

    def test_count_at_least_150(self):
        self.assertGreaterEqual(len(self.sites), 150)

    def test_unique_names(self):
        names = [site["name"].strip().lower() for site in self.sites]
        duplicates = [n for n, c in Counter(names).items() if c > 1]
        self.assertEqual(duplicates, [])
        self.assertEqual(len(names), len(set(names)))

    def test_bundled_database_is_valid(self):
        self.assertEqual(validate_sites(self.sites), [])

    def test_at_least_8_categories(self):
        categories = {site["category"] for site in self.sites}
        self.assertGreaterEqual(len(categories), 8)

    def test_every_url_is_https_template(self):
        for site in self.sites:
            with self.subTest(site=site["name"]):
                self.assertTrue(site["url"].startswith("https://"))
                self.assertIn("{username}", site["url"])

    def test_marker_sites_have_a_marker(self):
        for site in self.sites:
            if site["method"] == "marker":
                with self.subTest(site=site["name"]):
                    self.assertTrue(
                        site.get("marker_found") or site.get("marker_missing")
                    )


class TestFilterSites(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sites = load_sites()

    def test_filter_none_returns_all(self):
        result = filter_sites(self.sites)
        self.assertEqual(len(result), len(self.sites))
        self.assertIsNot(result, self.sites)

    def test_filter_single_category_string(self):
        result = filter_sites(self.sites, "dev")
        self.assertTrue(result)
        self.assertTrue(all(s["category"] == "dev" for s in result))
        expected = sum(1 for s in self.sites if s["category"] == "dev")
        self.assertEqual(len(result), expected)

    def test_filter_multiple_categories_case_insensitive(self):
        result = filter_sites(self.sites, ["Social", " GAMING "])
        self.assertTrue(result)
        self.assertTrue(
            all(s["category"] in {"social", "gaming"} for s in result)
        )

    def test_filter_unknown_category_returns_empty(self):
        self.assertEqual(filter_sites(self.sites, ["no-such-category"]), [])

    def test_filter_empty_categories_returns_empty(self):
        self.assertEqual(filter_sites(self.sites, []), [])


class TestValidateSites(unittest.TestCase):
    def _valid(self, **overrides):
        entry = {
            "name": "Example",
            "category": "social",
            "url": "https://example.com/{username}",
            "method": "status",
        }
        entry.update(overrides)
        return entry

    def test_valid_entry_has_no_errors(self):
        self.assertEqual(validate_sites([self._valid()]), [])

    def test_duplicate_names_rejected(self):
        errors = validate_sites([self._valid(), self._valid(name="example")])
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_missing_username_placeholder_rejected(self):
        errors = validate_sites([self._valid(url="https://example.com/user")])
        self.assertTrue(any("{username}" in e for e in errors))

    def test_non_https_rejected(self):
        errors = validate_sites(
            [self._valid(url="http://example.com/{username}")]
        )
        self.assertTrue(any("https" in e for e in errors))

    def test_invalid_method_rejected(self):
        errors = validate_sites([self._valid(method="magic")])
        self.assertTrue(any("method" in e for e in errors))

    def test_marker_method_requires_marker(self):
        errors = validate_sites([self._valid(method="marker")])
        self.assertTrue(any("marker" in e for e in errors))
        ok = self._valid(method="marker", marker_missing="not found")
        self.assertEqual(validate_sites([ok]), [])

    def test_bad_error_codes_rejected(self):
        errors = validate_sites([self._valid(error_codes=[404, "500"])])
        self.assertTrue(any("error_codes" in e for e in errors))
        errors = validate_sites([self._valid(error_codes=[9999])])
        self.assertTrue(any("error_codes" in e for e in errors))


class TestLoadSites(unittest.TestCase):
    def test_load_custom_path_list(self):
        data = [
            {
                "name": "Example",
                "category": "social",
                "url": "https://example.com/{username}",
                "method": "status",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(load_sites(path), data)
            self.assertEqual(load_sites(str(path)), data)

    def test_load_custom_path_wrapped_object(self):
        data = {"sites": []}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(load_sites(path), [])

    def test_load_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_sites("/nonexistent/definitely-missing-sites.json")


if __name__ == "__main__":
    unittest.main()
