"""Tests for apk_analyzer. Synthetic APKs are built as zips in temp dirs."""

import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import apk_analyzer as aa  # noqa: E402


def make_apk(directory, name="app.apk", files=None, stored=()):
    """Create a synthetic APK (a zip) and return its path.

    files: dict of entry name -> bytes. stored: names written uncompressed.
    """
    path = os.path.join(directory, name)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for entry_name, data in (files or {}).items():
            if entry_name in stored:
                zf.writestr(zipfile.ZipInfo(entry_name), data,
                            compress_type=zipfile.ZIP_STORED)
            else:
                zf.writestr(entry_name, data)
    return path


def sample_files():
    return {
        "AndroidManifest.xml": b"<manifest/>" * 10,
        "classes.dex": b"D" * 5000,
        "classes2.dex": b"E" * 3000,
        "resources.arsc": b"R" * 2000,
        "lib/arm64-v8a/libnative.so": b"N" * 8000,
        "lib/armeabi-v7a/libnative.so": b"N" * 6000,
        "assets/data.json": b'{"a": 1}' * 100,
        "res/drawable/icon.png": b"\x89PNG" + b"P" * 1000,
        "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
        "kotlin/kotlin.kotlin_builtins": b"K" * 500,
        "unknown.bin": b"U" * 100,
    }


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = aa.main(argv)
        return code, out.getvalue(), err.getvalue()


class TestHelpers(unittest.TestCase):
    def test_human_size_bytes(self):
        self.assertEqual(aa.human_size(0), "0 B")
        self.assertEqual(aa.human_size(512), "512 B")

    def test_human_size_kb_mb(self):
        self.assertEqual(aa.human_size(1536), "1.5 KB")
        self.assertEqual(aa.human_size(5 * 1024 * 1024), "5.0 MB")

    def test_human_size_negative(self):
        self.assertEqual(aa.human_size(-2048), "-2.0 KB")

    def test_parse_size_plain_and_units(self):
        self.assertEqual(aa.parse_size("1048576"), 1048576)
        self.assertEqual(aa.parse_size("500KB"), 500 * 1024)
        self.assertEqual(aa.parse_size("2 MB"), 2 * 1024 * 1024)
        self.assertEqual(aa.parse_size("1.5MB"), int(1.5 * 1024 * 1024))

    def test_parse_size_invalid(self):
        with self.assertRaises(ValueError):
            aa.parse_size("lots")

    def test_parse_growth_threshold_percent(self):
        self.assertEqual(aa.parse_growth_threshold("5%"), ("percent", 5.0))

    def test_parse_growth_threshold_bytes(self):
        self.assertEqual(aa.parse_growth_threshold("500KB"), ("bytes", 500 * 1024))

    def test_parse_growth_threshold_invalid_percent(self):
        with self.assertRaises(ValueError):
            aa.parse_growth_threshold("abc%")


class TestClassify(unittest.TestCase):
    def test_dex(self):
        self.assertEqual(aa.classify("classes.dex"), ("dex", None))
        self.assertEqual(aa.classify("classes3.dex"), ("dex", None))

    def test_native_lib_abi(self):
        self.assertEqual(aa.classify("lib/arm64-v8a/libx.so"),
                         ("native-libs", "arm64-v8a"))
        self.assertEqual(aa.classify("lib/x86_64/liby.so"),
                         ("native-libs", "x86_64"))

    def test_assets_res_meta_kotlin(self):
        self.assertEqual(aa.classify("assets/a.txt")[0], "assets")
        self.assertEqual(aa.classify("res/layout/main.xml")[0], "res")
        self.assertEqual(aa.classify("META-INF/CERT.RSA")[0], "meta-inf")
        self.assertEqual(aa.classify("kotlin/x.kotlin_builtins")[0], "kotlin")

    def test_resources_and_other(self):
        self.assertEqual(aa.classify("resources.arsc")[0], "resources")
        self.assertEqual(aa.classify("AndroidManifest.xml")[0], "resources")
        self.assertEqual(aa.classify("random/file.bin")[0], "other")


class TestAnalyze(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.path = make_apk(self.dir, files=sample_files())
        self.analysis = aa.load_archive(self.path)

    def test_file_count_and_totals(self):
        self.assertEqual(self.analysis.file_count, len(sample_files()))
        expected = sum(len(v) for v in sample_files().values())
        self.assertEqual(self.analysis.uncompressed_total, expected)
        self.assertGreater(self.analysis.archive_size, 0)
        self.assertLess(self.analysis.compressed_total,
                        self.analysis.uncompressed_total)

    def test_categories_cover_all_and_percent_sums(self):
        cats = self.analysis.categories()
        names = {c["category"] for c in cats}
        self.assertEqual(names, {"dex", "native-libs", "resources", "assets",
                                 "res", "meta-inf", "kotlin", "other"})
        self.assertAlmostEqual(sum(c["percent"] for c in cats), 100.0, delta=0.1)
        # Sorted largest first: native-libs (14000) before dex (8000).
        self.assertEqual(cats[0]["category"], "native-libs")

    def test_category_sizes(self):
        cats = {c["category"]: c for c in self.analysis.categories()}
        self.assertEqual(cats["dex"]["size"], 8000)
        self.assertEqual(cats["dex"]["file_count"], 2)
        self.assertLess(cats["dex"]["compression_ratio"], 1.0)

    def test_native_abis(self):
        abis = {a["abi"]: a for a in self.analysis.native_abis()}
        self.assertEqual(set(abis), {"arm64-v8a", "armeabi-v7a"})
        self.assertEqual(abis["arm64-v8a"]["size"], 8000)

    def test_largest_files_order_and_top(self):
        largest = self.analysis.largest_files(top=3)
        self.assertEqual(len(largest), 3)
        self.assertEqual(largest[0].name, "lib/arm64-v8a/libnative.so")
        sizes = [e.size for e in largest]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_largest_directories(self):
        dirs = self.analysis.largest_directories()
        names = [d["directory"] for d in dirs]
        self.assertIn("lib/arm64-v8a", names)
        self.assertIn("(root)", names)
        self.assertEqual(dirs[0]["size"], max(d["size"] for d in dirs))

    def test_to_dict_json_serializable(self):
        data = self.analysis.to_dict()
        encoded = json.dumps(data)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["file_count"], len(sample_files()))
        self.assertIn("suggestions", decoded)
        self.assertIn("largest_files", decoded)

    def test_multiple_abis_suggestion(self):
        types = [s["type"] for s in self.analysis.suggestions()]
        self.assertIn("multiple-abis", types)

    def test_directory_entries_skipped(self):
        path = os.path.join(self.dir, "dirs.apk")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("assets/", "")
            zf.writestr("assets/a.txt", b"hello")
        self.assertEqual(aa.load_archive(path).file_count, 1)

    def test_empty_archive(self):
        path = make_apk(self.dir, "empty.apk", files={})
        analysis = aa.load_archive(path)
        self.assertEqual(analysis.file_count, 0)
        self.assertEqual(analysis.categories(), [])
        self.assertEqual(analysis.to_dict()["overall_compression_ratio"], 1.0)


class TestSuggestions(TempDirTestCase):
    def suggestions_for(self, files, stored=()):
        path = make_apk(self.dir, files=files, stored=stored)
        return aa.load_archive(path).suggestions()

    def test_duplicate_files_detected(self):
        payload = b"same content" * 100
        sugg = self.suggestions_for({"assets/a.bin": payload,
                                     "assets/b.bin": payload,
                                     "classes.dex": b"D" * 10})
        dup = [s for s in sugg if s["type"] == "duplicate-files"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["potential_saving_bytes"], len(payload))
        self.assertEqual(dup[0]["files"], ["assets/a.bin", "assets/b.bin"])

    def test_no_duplicate_suggestion_when_unique(self):
        sugg = self.suggestions_for({"a.txt": b"one", "b.txt": b"two!"})
        self.assertNotIn("duplicate-files", [s["type"] for s in sugg])

    def test_stored_uncompressed_flagged(self):
        sugg = self.suggestions_for(
            {"assets/big.txt": b"compressible text " * 2000},
            stored=("assets/big.txt",))
        self.assertIn("uncompressed-stored", [s["type"] for s in sugg])

    def test_stored_resources_arsc_not_flagged(self):
        sugg = self.suggestions_for({"resources.arsc": b"R" * 50000},
                                    stored=("resources.arsc",))
        self.assertNotIn("uncompressed-stored", [s["type"] for s in sugg])

    def test_oversized_image_flagged(self):
        sugg = self.suggestions_for(
            {"res/drawable-hdpi/photo.png": b"P" * (600 * 1024)})
        self.assertIn("oversized-image", [s["type"] for s in sugg])

    def test_small_image_not_flagged(self):
        sugg = self.suggestions_for({"res/drawable/icon.png": b"P" * 1000})
        self.assertNotIn("oversized-image", [s["type"] for s in sugg])

    def test_debug_symbols_flagged(self):
        sugg = self.suggestions_for({"lib/arm64-v8a/libx.so.debug": b"S" * 100})
        self.assertIn("debug-symbols", [s["type"] for s in sugg])

    def test_large_native_lib_flagged(self):
        sugg = self.suggestions_for(
            {"lib/arm64-v8a/libbig.so": b"N" * (6 * 1024 * 1024)})
        self.assertIn("large-native-lib", [s["type"] for s in sugg])

    def test_large_asset_flagged(self):
        sugg = self.suggestions_for({"assets/video.mp4": b"V" * (2 * 1024 * 1024)})
        self.assertIn("large-asset", [s["type"] for s in sugg])

    def test_lean_apk_no_suggestions(self):
        sugg = self.suggestions_for({"classes.dex": b"D" * 100,
                                     "AndroidManifest.xml": b"<manifest/>"})
        self.assertEqual(sugg, [])


class TestCompare(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.old = make_apk(self.dir, "old.apk", files={
            "classes.dex": b"D" * 5000,
            "assets/old.txt": b"old" * 100,
            "res/drawable/icon.png": b"P" * 1000,
        })
        self.new = make_apk(self.dir, "new.apk", files={
            "classes.dex": b"D" * 9000,           # changed, grew
            "assets/new.txt": b"new" * 200,       # added
            "res/drawable/icon.png": b"P" * 1000,  # unchanged
        })
        self.result = aa.compare(aa.load_archive(self.old),
                                 aa.load_archive(self.new))

    def test_added_removed_changed(self):
        self.assertEqual([f["name"] for f in self.result["added_files"]],
                         ["assets/new.txt"])
        self.assertEqual([f["name"] for f in self.result["removed_files"]],
                         ["assets/old.txt"])
        changed = {c["name"]: c for c in self.result["changed_files"]}
        self.assertIn("classes.dex", changed)
        self.assertEqual(changed["classes.dex"]["delta"], 4000)
        self.assertNotIn("res/drawable/icon.png", changed)

    def test_biggest_growth_first_is_dex(self):
        self.assertEqual(self.result["biggest_growth"][0]["name"], "classes.dex")
        self.assertEqual(self.result["biggest_growth"][0]["delta"], 4000)

    def test_category_deltas(self):
        deltas = {c["category"]: c["delta"]
                  for c in self.result["category_deltas"]}
        self.assertEqual(deltas["dex"], 4000)
        self.assertEqual(deltas["assets"], 600 - 300)

    def test_archive_delta_and_percent(self):
        self.assertEqual(self.result["archive_delta"],
                         self.result["new_archive_size"]
                         - self.result["old_archive_size"])
        self.assertIsInstance(self.result["archive_delta_percent"], float)

    def test_identical_files_no_diff(self):
        result = aa.compare(aa.load_archive(self.old), aa.load_archive(self.old))
        self.assertEqual(result["archive_delta"], 0)
        self.assertEqual(result["added_files"], [])
        self.assertEqual(result["changed_files"], [])
        self.assertEqual(result["biggest_growth"], [])

    def test_growth_exceeds_bytes_and_percent(self):
        result = {"archive_delta": 600 * 1024, "archive_delta_percent": 12.0}
        self.assertTrue(aa.growth_exceeds(result, ("bytes", 500 * 1024)))
        self.assertFalse(aa.growth_exceeds(result, ("bytes", 1024 * 1024)))
        self.assertTrue(aa.growth_exceeds(result, ("percent", 10.0)))
        self.assertFalse(aa.growth_exceeds(result, ("percent", 20.0)))


class TestErrors(TempDirTestCase):
    def test_missing_file(self):
        with self.assertRaises(aa.ApkError):
            aa.load_archive(os.path.join(self.dir, "nope.apk"))

    def test_directory_rejected(self):
        with self.assertRaises(aa.ApkError):
            aa.load_archive(self.dir)

    def test_non_zip_file(self):
        path = os.path.join(self.dir, "fake.apk")
        with open(path, "wb") as fh:
            fh.write(b"this is not a zip at all")
        with self.assertRaises(aa.ApkError):
            aa.load_archive(path)

    def test_truncated_zip(self):
        path = make_apk(self.dir, files={"classes.dex": b"D" * 1000})
        with open(path, "r+b") as fh:
            fh.truncate(20)
        with self.assertRaises(aa.ApkError):
            aa.load_archive(path)


class TestCli(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.path = make_apk(self.dir, files=sample_files())

    def test_analyze_default_command(self):
        code, out, _ = self.run_cli([self.path])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("Breakdown by category", out)
        self.assertIn("native-libs", out)
        self.assertIn("Suggestions", out)

    def test_analyze_explicit_and_top(self):
        code, out, _ = self.run_cli(["analyze", self.path, "--top", "2"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("Largest files (top 2)", out)

    def test_analyze_json(self):
        code, out, _ = self.run_cli(["analyze", self.path, "--json"])
        self.assertEqual(code, aa.EXIT_OK)
        data = json.loads(out)
        self.assertEqual(data["file_count"], len(sample_files()))
        self.assertTrue(any(c["category"] == "dex" for c in data["categories"]))

    def test_analyze_no_suggestions(self):
        code, out, _ = self.run_cli(["analyze", self.path, "--no-suggestions"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertNotIn("Suggestions to reduce size", out)

    def test_analyze_missing_file_exit_1(self):
        code, _, err = self.run_cli(["analyze", os.path.join(self.dir, "x.apk")])
        self.assertEqual(code, aa.EXIT_ERROR)
        self.assertIn("error:", err)

    def test_analyze_corrupt_exit_1(self):
        bad = os.path.join(self.dir, "bad.apk")
        with open(bad, "wb") as fh:
            fh.write(b"garbage")
        code, _, err = self.run_cli(["analyze", bad])
        self.assertEqual(code, aa.EXIT_ERROR)
        self.assertIn("not a valid", err)

    def test_no_args_usage_exit_2(self):
        code, out, _ = self.run_cli([])
        self.assertEqual(code, aa.EXIT_USAGE)
        self.assertIn("usage", out.lower())

    def test_files_command_filters(self):
        code, out, _ = self.run_cli(["files", self.path, "--ext", "so"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("libnative.so", out)
        self.assertNotIn("classes.dex", out)

    def test_files_category_and_min_size(self):
        code, out, _ = self.run_cli(
            ["files", self.path, "--category", "dex", "--min-size", "4KB"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("classes.dex", out)
        self.assertNotIn("classes2.dex", out)

    def test_files_json(self):
        code, out, _ = self.run_cli(["files", self.path, "--ext", ".dex", "--json"])
        self.assertEqual(code, aa.EXIT_OK)
        data = json.loads(out)
        self.assertEqual(data["matched"], 2)

    def test_files_no_match(self):
        code, out, _ = self.run_cli(["files", self.path, "--ext", ".xyz"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("No files matched", out)

    def test_compare_cli_and_json(self):
        new_path = make_apk(self.dir, "new.apk",
                            files={"classes.dex": b"D" * 20000})
        code, out, _ = self.run_cli(["compare", self.path, new_path])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("Category deltas", out)
        code, out, _ = self.run_cli(["compare", self.path, new_path, "--json"])
        self.assertEqual(code, aa.EXIT_OK)
        self.assertIn("biggest_growth", json.loads(out))

    def test_compare_size_gate_fails_with_exit_3(self):
        small = make_apk(self.dir, "small.apk", files={"classes.dex": b"D" * 100})
        # Random-ish incompressible growth so archive really grows.
        big = make_apk(self.dir, "big.apk",
                       files={"classes.dex": os.urandom(300 * 1024)})
        code, _, err = self.run_cli(
            ["compare", small, big, "--fail-if-grows-by", "100KB"])
        self.assertEqual(code, aa.EXIT_SIZE_GATE)
        self.assertIn("SIZE GATE FAILED", err)

    def test_compare_size_gate_passes(self):
        code, _, _ = self.run_cli(
            ["compare", self.path, self.path, "--fail-if-grows-by", "1KB"])
        self.assertEqual(code, aa.EXIT_OK)

    def test_compare_size_gate_percent(self):
        small = make_apk(self.dir, "s.apk", files={"classes.dex": os.urandom(1000)})
        big = make_apk(self.dir, "b.apk",
                       files={"classes.dex": os.urandom(100 * 1024)})
        code, _, _ = self.run_cli(
            ["compare", small, big, "--fail-if-grows-by", "5%"])
        self.assertEqual(code, aa.EXIT_SIZE_GATE)

    def test_compare_invalid_gate_value(self):
        code, _, err = self.run_cli(
            ["compare", self.path, self.path, "--fail-if-grows-by", "banana"])
        self.assertEqual(code, aa.EXIT_USAGE)
        self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
