#!/usr/bin/env python3
"""
Automated unittest suite for NAS VaultGuard & Smart Archive Skill.
Tests:
  - Read-only directory scanning, category breakdown, symlink skipping
  - Exact SHA-256 duplicate waste detection and recoverable bytes math
  - Hygiene flags (oversized, stale, unorganized downloads)
  - Pure-Python metadata extraction (Markdown, JSON, CSV, SVG, PNG, JPEG + EXIF)
  - Natural-language search queries & ranking
  - Deterministic Dry-Run -> Apply -> Rollback lossless round-trip + safety guards
  - Local HTTP API & Dashboard endpoints (ThreadingHTTPServer on ephemeral port)
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nas_skill import (
    JOURNAL_DIR_NAME,
    _make_minimal_jpeg_with_exif,
    _make_minimal_png,
    apply_organization_plan,
    build_organization_plan,
    list_journals,
    rollback_plan,
    scan_vault,
    search_vault,
    seed_demo_vault,
    sha256_file,
)
from server import create_server


def _snapshot_tree(root: Path) -> dict[str, str]:
    """Return {rel_posix_path: sha256} for all user files (ignoring undo journals)."""
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if JOURNAL_DIR_NAME in p.parts or not p.is_file() or p.is_symlink():
            continue
        snap[p.relative_to(root).as_posix()] = sha256_file(p)
    return snap


class TestNasVaultGuardCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vaultguard_test_")
        self.root = Path(self._tmp.name)
        seed_demo_vault(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_scan_is_read_only_and_detects_duplicates(self) -> None:
        before = _snapshot_tree(self.root)
        report = scan_vault(self.root, oversized_mb=1.0, stale_days=180)
        after = _snapshot_tree(self.root)
        self.assertEqual(before, after)
        self.assertTrue(report["read_only"])

        # Demo vault has 11 seeded files with 2 exact duplicate pairs (kyoto jpg + diagram png)
        summary = report["summary"]
        self.assertEqual(summary["total_files"], 11)
        self.assertEqual(summary["duplicate_groups"], 2)
        self.assertEqual(summary["duplicate_copies"], 2)
        self.assertGreater(summary["recoverable_bytes"], 0)

        # Verify recoverable_bytes equals exact sum of duplicate group savings
        expected_savings = sum(g["recoverable_bytes"] for g in report["duplicate_groups"])
        self.assertEqual(summary["recoverable_bytes"], expected_savings)

    def test_hygiene_flags_oversized_stale_unorganized(self) -> None:
        report = scan_vault(self.root, oversized_mb=1.0, stale_days=180)
        oversized_paths = {x["rel_path"] for x in report["hygiene"]["oversized"]}
        stale_paths = {x["rel_path"] for x in report["hygiene"]["stale"]}
        unorg_paths = {x["rel_path"] for x in report["hygiene"]["unorganized"]}

        self.assertIn("Downloads/raw_camera_dump_backup.bin", oversized_paths)
        self.assertIn("old_tax_notes_2023.txt", stale_paths)
        self.assertIn("Downloads/IMG_20261014_Kyoto_Sunset.jpg", unorg_paths)
        self.assertIn("old_tax_notes_2023.txt", unorg_paths)

    def test_zero_dependency_metadata_extractors(self) -> None:
        report = scan_vault(self.root, oversized_mb=1.0, stale_days=180)
        by_path = {f["rel_path"]: f for f in report["files"]}

        # JPEG SOF0 dimensions + EXIF IFD0 camera & capture date
        kyoto = by_path["Downloads/IMG_20261014_Kyoto_Sunset.jpg"]
        self.assertEqual(kyoto["metadata"]["format"], "JPEG")
        self.assertEqual(kyoto["metadata"]["width"], 4032)
        self.assertEqual(kyoto["metadata"]["height"], 3024)
        self.assertEqual(kyoto["metadata"]["camera_make"], "Sony")
        self.assertEqual(kyoto["metadata"]["camera_model"], "ILCE-7M4")
        self.assertEqual(kyoto["metadata"]["exif_datetime"], "2026:10:14 17:42:10")
        self.assertEqual(kyoto["year_month"], "2026-10")

        # PNG IHDR dimensions
        png = by_path["Work/Q4_Reports/architecture_diagram.png"]
        self.assertEqual(png["metadata"]["format"], "PNG")
        self.assertEqual(png["metadata"]["width"], 120)
        self.assertEqual(png["metadata"]["height"], 80)
        self.assertEqual(png["metadata"]["color_type"], "RGB")

        # SVG viewBox & title
        svg = by_path["Downloads/family_tree_badge.svg"]
        self.assertEqual(svg["metadata"]["format"], "SVG")
        self.assertEqual(svg["metadata"]["dimensions"], "240x120")
        self.assertEqual(svg["metadata"]["title"], "Family Archive Crest")

        # Markdown title & headings
        md = by_path["Work/Q4_Reports/q4_budget_summary.md"]
        self.assertEqual(md["metadata"]["format"], "Markdown")
        self.assertIn("Q4 2026 NAS Storage", md["metadata"]["title"])

        # CSV headers & row count
        csv_f = by_path["Downloads/invoices_2026_final_v2.csv"]
        self.assertEqual(csv_f["metadata"]["format"], "CSV")
        self.assertEqual(csv_f["metadata"]["rows"], 3)
        self.assertEqual(csv_f["metadata"]["headers"], ["invoice_id", "vendor", "amount_usd", "status"])

        # JSON top keys
        json_f = by_path["Downloads/nas_backup_policy.json"]
        self.assertEqual(json_f["metadata"]["format"], "JSON")
        self.assertTrue(json_f["metadata"]["valid_json"])
        self.assertIn("zero_delete", json_f["metadata"]["top_keys"])

    def test_natural_language_search_queries(self) -> None:
        idx = scan_vault(self.root, oversized_mb=1.0, stale_days=180)

        # EXIF + year + category search ("Bring Memories to Life")
        res_sony = search_vault(idx, "photos from 2026 Sony")
        paths_sony = [r["rel_path"] for r in res_sony["results"]]
        self.assertGreaterEqual(len(paths_sony), 1)
        self.assertTrue(all("Kyoto" in p for p in paths_sony))

        # Duplicates filter
        res_dupes = search_vault(idx, "duplicates")
        self.assertEqual(res_dupes["count"], 4)  # 2 pairs = 4 files flagged duplicate

        # Size filter
        res_big = search_vault(idx, "> 500kb")
        self.assertEqual([r["rel_path"] for r in res_big["results"]], ["Downloads/raw_camera_dump_backup.bin"])

        # CSV metadata / filename search
        res_csv = search_vault(idx, "invoices csv")
        self.assertEqual([r["rel_path"] for r in res_csv["results"]], ["Downloads/invoices_2026_final_v2.csv"])

        # Stale files
        res_stale = search_vault(idx, "stale")
        self.assertEqual([r["rel_path"] for r in res_stale["results"]], ["old_tax_notes_2023.txt"])

    def test_symlink_is_skipped_and_never_escapes_root(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="vaultguard_outside_"))
        try:
            secret = outside_dir / "outside_secret.txt"
            secret.write_text("DO_NOT_TOUCH", encoding="utf-8")
            link = self.root / "Downloads" / "escape_link.txt"
            link.symlink_to(secret)
            report = scan_vault(self.root, oversized_mb=1.0, stale_days=180)
            self.assertEqual(report["summary"]["skipped_symlinks"], 1)
            self.assertNotIn("Downloads/escape_link.txt", {f["rel_path"] for f in report["files"]})
        finally:
            import shutil
            shutil.rmtree(outside_dir, ignore_errors=True)

    def test_dry_run_apply_rollback_round_trip_is_lossless(self) -> None:
        before_tree = _snapshot_tree(self.root)
        before_hashes = sorted(before_tree.values())

        # Deterministic dry-run plan (calling twice yields identical plan_id)
        plan1 = build_organization_plan(self.root, oversized_mb=1.0)
        plan2 = build_organization_plan(self.root, oversized_mb=1.0)
        self.assertEqual(plan1["plan_id"], plan2["plan_id"])
        self.assertEqual(plan1["mode"], "dry_run")
        self.assertFalse(plan1["safety_guarantees"]["deletes_files"])
        self.assertGreater(plan1["summary"]["total_moves"], 0)
        self.assertEqual(plan1["summary"]["duplicates_quarantined"], 2)

        # Dry-run MUST NOT modify disk
        self.assertEqual(_snapshot_tree(self.root), before_tree)

        # Apply plan
        applied = apply_organization_plan(self.root, plan1)
        self.assertTrue(applied["ok"])
        self.assertEqual(applied["applied_moves"], plan1["summary"]["total_moves"])

        # Zero files deleted: exact same multiset of file SHA-256s after apply!
        mid_tree = _snapshot_tree(self.root)
        self.assertEqual(len(mid_tree), len(before_tree))
        self.assertEqual(sorted(mid_tree.values()), before_hashes)
        self.assertTrue(any(p.startswith("Archive/Photos/2026/10/") for p in mid_tree))
        self.assertTrue(any(p.startswith("Archive/Duplicates_Review/") for p in mid_tree))

        # Journal listed
        journals = list_journals(self.root)
        self.assertEqual(len(journals), 1)
        self.assertEqual(journals[0]["plan_id"], plan1["plan_id"])
        self.assertEqual(journals[0]["status"], "applied")

        # Rollback restores exact original paths & bytes
        rb = rollback_plan(self.root, plan1["plan_id"])
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["restored_moves"], applied["applied_moves"])
        self.assertEqual(_snapshot_tree(self.root), before_tree)
        self.assertFalse((self.root / "Archive").exists())

        # Second rollback is idempotent
        rb2 = rollback_plan(self.root, plan1["plan_id"])
        self.assertTrue(rb2["already_rolled_back"])
        self.assertEqual(rb2["restored_moves"], 0)

    def test_apply_refuses_path_traversal_and_hash_drift(self) -> None:
        plan = build_organization_plan(self.root, oversized_mb=1.0)
        # Tamper target path to try escaping sandbox
        bad_plan = json.loads(json.dumps(plan))
        bad_plan["operations"][0]["dst"] = "../../escaped.txt"
        with self.assertRaises(ValueError):
            apply_organization_plan(self.root, bad_plan)

        # Tamper a source file after dry-run: apply must refuse due to SHA-256 drift
        target_rel = plan["operations"][0]["src"]
        (self.root / target_rel).write_bytes(b"modified after dry-run")
        with self.assertRaises(ValueError):
            apply_organization_plan(self.root, plan)


class TestVaultGuardHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vaultguard_http_")
        self.root = Path(self._tmp.name)
        seed_demo_vault(self.root)
        self.srv = create_server("127.0.0.1", 0, self.root, oversized_mb=1.0, quiet=True)
        self.host, self.port = self.srv.server_address
        self.base = f"http://{self.host}:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _get(self, path: str) -> tuple[int, bytes, str]:
        with urllib.request.urlopen(self.base + path, timeout=5) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")

    def _post_json(self, path: str, body: dict) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_dashboard_html_and_health(self) -> None:
        status, raw, ctype = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn(b"NAS VaultGuard", raw)

        status, raw, _ = self._get("/api/health")
        self.assertEqual(status, 200)
        health = json.loads(raw.decode("utf-8"))
        self.assertTrue(health["ok"])
        self.assertTrue(health["zero_deletion"])

    def test_full_http_scan_search_plan_apply_rollback_lifecycle(self) -> None:
        before = _snapshot_tree(self.root)

        # GET /api/scan
        status, raw, _ = self._get("/api/scan")
        self.assertEqual(status, 200)
        scan = json.loads(raw.decode("utf-8"))
        self.assertEqual(scan["summary"]["total_files"], 11)
        self.assertEqual(scan["summary"]["duplicate_groups"], 2)

        # GET /api/search
        q = urllib.parse.quote("photos from 2026 Sony")
        status, raw, _ = self._get(f"/api/search?q={q}")
        self.assertEqual(status, 200)
        search = json.loads(raw.decode("utf-8"))
        self.assertGreaterEqual(search["count"], 1)

        # POST /api/plan (dry-run)
        status, plan = self._post_json("/api/plan", {"quarantine_duplicates": True, "organize_unorganized": True})
        self.assertEqual(status, 200)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertGreater(plan["summary"]["total_moves"], 0)
        self.assertEqual(_snapshot_tree(self.root), before)

        # POST /api/apply
        status, applied = self._post_json("/api/apply", {"plan": plan})
        self.assertEqual(status, 200)
        self.assertTrue(applied["ok"])
        self.assertEqual(applied["applied_moves"], plan["summary"]["total_moves"])

        # GET /api/journals
        status, raw, _ = self._get("/api/journals")
        self.assertEqual(status, 200)
        journals = json.loads(raw.decode("utf-8"))["journals"]
        self.assertEqual(journals[0]["plan_id"], plan["plan_id"])

        # POST /api/rollback
        status, rb = self._post_json("/api/rollback", {"plan_id": plan["plan_id"]})
        self.assertEqual(status, 200)
        self.assertTrue(rb["ok"])
        self.assertEqual(_snapshot_tree(self.root), before)

        # Sandbox guard: rejecting outside root path with 403
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/api/scan?root=/tmp", timeout=5)
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
