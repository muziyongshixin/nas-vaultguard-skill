#!/usr/bin/env python3
"""
NAS VaultGuard & Smart Archive Skill
====================================
Zero-dependency Python 3 local NAS indexer, duplicate waste detector,
pure-Python metadata extractor (Text/Markdown/JSON/CSV/SVG/PNG/JPEG+EXIF),
natural-language search engine, and lossless Dry-Run -> Apply -> Rollback
organization planner.

Safety invariants:
- Read-only by default: scanning and searching NEVER mutate files.
- Zero deletion: apply ONLY moves files inside the sandboxed root.
- Full undo journal: every apply persists SHA-256 hashes and original paths
  so rollback restores the exact prior tree byte-for-byte.
- Symlink-safe & traversal-proof: symlinks are never followed outside root.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

JOURNAL_DIR_NAME = ".vaultguard_journal"
SKIP_DIRS = {JOURNAL_DIR_NAME, ".git", "__pycache__", ".DS_Store", "node_modules", "@eaDir", "#recycle"}

CATEGORY_EXTENSIONS: Dict[str, set[str]] = {
    "photos": {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".tiff", ".tif", ".svg", ".raw", ".dng"},
    "videos": {".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".wmv"},
    "audio": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a"},
    "documents": {".pdf", ".md", ".markdown", ".txt", ".doc", ".docx", ".rtf", ".odt", ".ppt", ".pptx"},
    "spreadsheets": {".csv", ".tsv", ".xls", ".xlsx", ".ods", ".numbers"},
    "data": {".json", ".jsonl", ".yaml", ".yml", ".xml", ".toml", ".ini", ".sql", ".db", ".sqlite"},
    "code": {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".sh", ".html", ".css"},
    "archives": {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".dmg", ".iso"},
}

EXT_TO_CATEGORY: Dict[str, str] = {
    ext: cat for cat, exts in CATEGORY_EXTENSIONS.items() for ext in exts
}

UNORGANIZED_DIR_NAMES = {"downloads", "download", "inbox", "unsorted", "temp", "tmp", "desktop", "misc"}
UNORGANIZED_NAME_PATTERNS = [
    re.compile(r"^img[_-]?\d+", re.IGNORECASE),
    re.compile(r"^dsc[_-]?\d+", re.IGNORECASE),
    re.compile(r"^pxl[_-]?\d+", re.IGNORECASE),
    re.compile(r"^screenshot", re.IGNORECASE),
    re.compile(r"^screen\s?shot", re.IGNORECASE),
    re.compile(r"^copy of ", re.IGNORECASE),
    re.compile(r"\(\d+\)\.[^.]+$"),
    re.compile(r"(?:_final|_v\d+|_backup|_old|_copy)\.[^.]+$", re.IGNORECASE),
    re.compile(r"^untitled", re.IGNORECASE),
]

MONTH_NAMES = {
    "jan": 1, "january": 1,
    "feb": 2, "february": 2,
    "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "may": 5,
    "jun": 6, "june": 6,
    "jul": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}

CATEGORY_SYNONYMS: Dict[str, str] = {
    "photo": "photos", "photos": "photos", "image": "photos", "images": "photos",
    "picture": "photos", "pictures": "photos", "pic": "photos", "pics": "photos",
    "memory": "photos", "memories": "photos",
    "video": "videos", "videos": "videos", "movie": "videos", "movies": "videos", "clip": "videos",
    "audio": "audio", "music": "audio", "podcast": "audio", "song": "audio", "songs": "audio",
    "doc": "documents", "docs": "documents", "document": "documents", "documents": "documents",
    "note": "documents", "notes": "documents", "markdown": "documents", "report": "documents", "reports": "documents",
    "sheet": "spreadsheets", "sheets": "spreadsheets", "spreadsheet": "spreadsheets", "spreadsheets": "spreadsheets", "csv": "spreadsheets",
    "data": "data", "json": "data", "config": "data",
    "code": "code", "script": "code", "scripts": "code", "source": "code",
    "archive": "archives", "archives": "archives", "zip": "archives", "backup": "archives",
}

STOPWORDS = {
    "a", "an", "and", "are", "all", "by", "find", "for", "from", "get", "in",
    "is", "list", "me", "my", "of", "on", "or", "show", "the", "to", "with", "files", "file",
}


def format_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def sha256_file(file_path: Path, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_within_root(root: Path, target: Path) -> Path:
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Path escapes sandboxed vault root: {target}") from exc
    return resolved_target


def classify_extension(ext: str) -> str:
    return EXT_TO_CATEGORY.get(ext.lower(), "other")


# ---------------------------------------------------------------------------
# Zero-Dependency Metadata Extractors (Text, Markdown, JSON, CSV, SVG, PNG, JPEG/EXIF)
# ---------------------------------------------------------------------------

def _extract_png_metadata(data: bytes) -> Dict[str, Any]:
    # PNG signature (8 bytes) + length (4) + "IHDR" (4) + width(4) height(4) bit_depth(1) color_type(1)
    if len(data) < 26 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return {"format": "PNG", "valid_header": False}
    width, height, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
    color_names = {0: "Grayscale", 2: "RGB", 3: "Indexed", 4: "Grayscale+Alpha", 6: "RGBA"}
    return {
        "format": "PNG",
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_names.get(color_type, str(color_type)),
        "dimensions": f"{width}x{height}",
    }


def _parse_exif_ifd0(tiff_bytes: bytes) -> Dict[str, str]:
    """Minimal pure-Python TIFF/EXIF IFD0 parser for Make, Model, DateTime."""
    out: Dict[str, str] = {}
    if len(tiff_bytes) < 8:
        return out
    endian_tag = tiff_bytes[:2]
    if endian_tag == b"II":
        endian = "<"
    elif endian_tag == b"MM":
        endian = ">"
    else:
        return out
    magic = struct.unpack(endian + "H", tiff_bytes[2:4])[0]
    if magic != 42:
        return out
    ifd_offset = struct.unpack(endian + "I", tiff_bytes[4:8])[0]
    if ifd_offset + 2 > len(tiff_bytes):
        return out
    entry_count = struct.unpack(endian + "H", tiff_bytes[ifd_offset:ifd_offset + 2])[0]
    tag_map = {0x010F: "camera_make", 0x0110: "camera_model", 0x0132: "exif_datetime", 0x010E: "image_description"}
    pos = ifd_offset + 2
    for _ in range(min(entry_count, 64)):
        if pos + 12 > len(tiff_bytes):
            break
        tag, field_type, count, value_offset = struct.unpack(endian + "HHII", tiff_bytes[pos:pos + 12])
        pos += 12
        if tag in tag_map and field_type == 2 and count > 0:  # ASCII string
            if count <= 4:
                raw_val = tiff_bytes[pos - 4:pos - 4 + count]
            elif value_offset + count <= len(tiff_bytes):
                raw_val = tiff_bytes[value_offset:value_offset + count]
            else:
                continue
            decoded = raw_val.split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
            if decoded:
                out[tag_map[tag]] = decoded
    return out


def _extract_jpeg_metadata(data: bytes) -> Dict[str, Any]:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return {"format": "JPEG", "valid_header": False}
    meta: Dict[str, Any] = {"format": "JPEG"}
    idx = 2
    n = len(data)
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while idx + 4 <= n:
        if data[idx] != 0xFF:
            idx += 1
            continue
        while idx < n and data[idx] == 0xFF:
            idx += 1
        if idx >= n:
            break
        marker = data[idx]
        idx += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if idx + 2 > n:
            break
        seg_len = struct.unpack(">H", data[idx:idx + 2])[0]
        if seg_len < 2 or idx + seg_len > n:
            break
        seg = data[idx + 2:idx + seg_len]
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            meta.update(_parse_exif_ifd0(seg[6:]))
        elif marker in sof_markers and len(seg) >= 5:
            precision, height, width = struct.unpack(">BHH", seg[:5])
            meta["width"] = width
            meta["height"] = height
            meta["precision_bits"] = precision
            meta["dimensions"] = f"{width}x{height}"
        if marker == 0xDA:  # Start of Scan
            break
        idx += seg_len
    return meta


def _extract_svg_metadata(text: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"format": "SVG"}
    vb = re.search(r'viewBox\s*=\s*["\']([^"\']+)["\']', text, re.IGNORECASE)
    if vb:
        meta["viewBox"] = vb.group(1).strip()
        parts = vb.group(1).replace(",", " ").split()
        if len(parts) == 4:
            meta["dimensions"] = f"{parts[2]}x{parts[3]}"
    w = re.search(r'<svg[^>]*\bwidth\s*=\s*["\']([^"\']+)["\']', text, re.IGNORECASE)
    h = re.search(r'<svg[^>]*\bheight\s*=\s*["\']([^"\']+)["\']', text, re.IGNORECASE)
    if w and h and "dimensions" not in meta:
        meta["dimensions"] = f"{w.group(1).strip()}x{h.group(1).strip()}"
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if title:
        meta["title"] = re.sub(r"\s+", " ", title.group(1)).strip()[:120]
    return meta


def _extract_text_metadata(text: str, ext: str) -> Dict[str, Any]:
    lines = text.splitlines()
    words = re.findall(r"\S+", text)
    meta: Dict[str, Any] = {
        "format": "Markdown" if ext in (".md", ".markdown") else "Text",
        "lines": len(lines),
        "words": len(words),
    }
    if ext in (".md", ".markdown"):
        headings = [m.group(2).strip() for line in lines if (m := re.match(r"^(#{1,3})\s+(.+)", line))]
        if headings:
            meta["title"] = headings[0][:120]
            meta["headings"] = headings[:8]
    else:
        for line in lines:
            stripped = line.strip()
            if stripped:
                meta["title"] = stripped[:120]
                break
    snippet = re.sub(r"\s+", " ", text).strip()[:240]
    if snippet:
        meta["snippet"] = snippet
    return meta


def _extract_json_metadata(text: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {"format": "JSON", "valid_json": False}
    if isinstance(parsed, dict):
        keys = list(parsed.keys())[:20]
        return {
            "format": "JSON",
            "valid_json": True,
            "root_type": "object",
            "key_count": len(parsed),
            "top_keys": keys,
            "snippet": f"JSON object with keys: {', '.join(str(k) for k in keys[:10])}",
        }
    if isinstance(parsed, list):
        return {
            "format": "JSON",
            "valid_json": True,
            "root_type": "array",
            "item_count": len(parsed),
            "snippet": f"JSON array with {len(parsed)} items",
        }
    return {"format": "JSON", "valid_json": True, "root_type": type(parsed).__name__}


def _extract_csv_metadata(text: str) -> Dict[str, Any]:
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return {"format": "CSV", "rows": 0, "columns": 0, "headers": []}
    headers = [cell.strip() for cell in rows[0][:25]]
    data_rows = max(0, len(rows) - 1)
    return {
        "format": "CSV",
        "rows": data_rows,
        "columns": len(rows[0]),
        "headers": headers,
        "snippet": f"Columns: {', '.join(headers[:10])} ({data_rows} rows)",
    }


def extract_metadata(file_path: Path, ext: str, max_read_bytes: int = 131072) -> Dict[str, Any]:
    ext_l = ext.lower()
    try:
        with file_path.open("rb") as fh:
            raw = fh.read(max_read_bytes)
    except OSError:
        return {}

    if ext_l == ".png":
        return _extract_png_metadata(raw)
    if ext_l in (".jpg", ".jpeg"):
        return _extract_jpeg_metadata(raw)
    if ext_l == ".svg":
        return _extract_svg_metadata(raw.decode("utf-8", errors="ignore"))
    if ext_l == ".json":
        return _extract_json_metadata(raw.decode("utf-8", errors="ignore"))
    if ext_l == ".csv":
        return _extract_csv_metadata(raw.decode("utf-8", errors="ignore"))
    if ext_l in (".txt", ".md", ".markdown", ".log", ".yaml", ".yml", ".toml", ".ini", ".py", ".js", ".ts", ".html", ".css"):
        return _extract_text_metadata(raw.decode("utf-8", errors="ignore"), ext_l)
    return {}


# ---------------------------------------------------------------------------
# Scanning, Duplicate Analysis, Hygiene Alerts & Search
# ---------------------------------------------------------------------------

def _is_unorganized(rel_parts: Tuple[str, ...], filename: str) -> Tuple[bool, str]:
    parent_lower = {p.lower() for p in rel_parts[:-1]}
    if parent_lower & UNORGANIZED_DIR_NAMES:
        folder = next(p for p in rel_parts[:-1] if p.lower() in UNORGANIZED_DIR_NAMES)
        return True, f"Sitting in unorganized folder '{folder}'"
    if len(rel_parts) == 1:
        return True, "Loose file at vault root"
    for pat in UNORGANIZED_NAME_PATTERNS:
        if pat.search(filename):
            return True, f"Raw/unorganized filename pattern ({filename})"
    return False, ""


def scan_vault(
    root_dir: str | Path,
    *,
    oversized_mb: float = 10.0,
    stale_days: int = 180,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    root = Path(root_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Vault directory not found: {root}")

    now_epoch = now_ts if now_ts is not None else dt.datetime.now(dt.timezone.utc).timestamp()
    oversized_bytes = int(oversized_mb * 1024 * 1024)
    stale_cutoff = now_epoch - (stale_days * 86400)

    files: List[Dict[str, Any]] = []
    skipped_symlinks: List[str] = []
    by_hash: Dict[str, List[Dict[str, Any]]] = {}
    category_stats: Dict[str, Dict[str, int]] = {}
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Prune internal/ignored directories deterministically
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if fname in SKIP_DIRS or fname.startswith(".vaultguard_"):
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                skipped_symlinks.append(str(fpath.relative_to(root)))
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            if not fpath.is_file():
                continue

            rel_path = fpath.relative_to(root).as_posix()
            rel_parts = fpath.relative_to(root).parts
            ext = fpath.suffix.lower()
            category = classify_extension(ext)
            digest = sha256_file(fpath)
            mtime_dt = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc)
            metadata = extract_metadata(fpath, ext)

            # Prefer EXIF capture date for memories if available
            capture_year = mtime_dt.year
            capture_month = mtime_dt.month
            exif_dt_str = metadata.get("exif_datetime")
            if isinstance(exif_dt_str, str) and re.match(r"^\d{4}:\d{2}:\d{2}", exif_dt_str):
                try:
                    capture_year = int(exif_dt_str[0:4])
                    capture_month = int(exif_dt_str[5:7])
                except ValueError:
                    pass

            unorg, unorg_reason = _is_unorganized(rel_parts, fname)
            is_oversized = st.st_size >= oversized_bytes
            is_stale = st.st_mtime < stale_cutoff

            flags: List[str] = []
            if is_oversized:
                flags.append("oversized")
            if is_stale:
                flags.append("stale")
            if unorg:
                flags.append("unorganized")

            record: Dict[str, Any] = {
                "rel_path": rel_path,
                "name": fname,
                "ext": ext,
                "category": category,
                "size_bytes": st.st_size,
                "size_human": format_bytes(st.st_size),
                "sha256": digest,
                "mtime_epoch": st.st_mtime,
                "modified_iso": mtime_dt.isoformat(),
                "year": capture_year,
                "month": capture_month,
                "year_month": f"{capture_year:04d}-{capture_month:02d}",
                "metadata": metadata,
                "flags": flags,
                "unorganized_reason": unorg_reason,
                "is_duplicate": False,
                "duplicate_group_size": 1,
            }
            files.append(record)
            total_bytes += st.st_size

            cat_entry = category_stats.setdefault(category, {"count": 0, "bytes": 0})
            cat_entry["count"] += 1
            cat_entry["bytes"] += st.st_size

            if st.st_size > 0:
                by_hash.setdefault(digest, []).append(record)

    # Duplicate groups (exact SHA-256 match, size > 0)
    duplicate_groups: List[Dict[str, Any]] = []
    recoverable_bytes = 0
    duplicate_file_count = 0
    for digest, members in sorted(by_hash.items(), key=lambda kv: (-kv[1][0]["size_bytes"] * (len(kv[1]) - 1), kv[0])):
        if len(members) < 2:
            continue
        # Canonical "keep" prefers already-organized path, then earliest mtime, then shortest path
        ordered = sorted(
            members,
            key=lambda m: ("unorganized" in m["flags"], m["mtime_epoch"], len(m["rel_path"]), m["rel_path"]),
        )
        keeper = ordered[0]
        copies = ordered[1:]
        wasted = keeper["size_bytes"] * len(copies)
        recoverable_bytes += wasted
        duplicate_file_count += len(copies)
        for m in ordered:
            m["is_duplicate"] = True
            m["duplicate_group_size"] = len(ordered)
            if "duplicate" not in m["flags"]:
                m["flags"].append("duplicate")
        duplicate_groups.append({
            "sha256": digest,
            "file_size_bytes": keeper["size_bytes"],
            "file_size_human": format_bytes(keeper["size_bytes"]),
            "count": len(ordered),
            "recoverable_bytes": wasted,
            "recoverable_human": format_bytes(wasted),
            "keep": keeper["rel_path"],
            "duplicates": [c["rel_path"] for c in copies],
        })

    # Hygiene alerts summary
    oversized_list = [f for f in files if "oversized" in f["flags"]]
    stale_list = [f for f in files if "stale" in f["flags"]]
    unorganized_list = [f for f in files if "unorganized" in f["flags"]]

    categories_sorted = [
        {
            "category": cat,
            "count": stats["count"],
            "bytes": stats["bytes"],
            "human": format_bytes(stats["bytes"]),
            "percent": round((stats["bytes"] / total_bytes * 100.0), 1) if total_bytes > 0 else 0.0,
        }
        for cat, stats in sorted(category_stats.items(), key=lambda kv: (-kv[1]["bytes"], kv[0]))
    ]

    return {
        "root": str(root),
        "scanned_at": dt.datetime.fromtimestamp(now_epoch, tz=dt.timezone.utc).isoformat(),
        "read_only": True,
        "summary": {
            "total_files": len(files),
            "total_bytes": total_bytes,
            "total_human": format_bytes(total_bytes),
            "duplicate_groups": len(duplicate_groups),
            "duplicate_copies": duplicate_file_count,
            "recoverable_bytes": recoverable_bytes,
            "recoverable_human": format_bytes(recoverable_bytes),
            "oversized_count": len(oversized_list),
            "stale_count": len(stale_list),
            "unorganized_count": len(unorganized_list),
            "skipped_symlinks": len(skipped_symlinks),
        },
        "thresholds": {
            "oversized_mb": oversized_mb,
            "stale_days": stale_days,
        },
        "categories": categories_sorted,
        "duplicate_groups": duplicate_groups,
        "hygiene": {
            "oversized": [{"rel_path": f["rel_path"], "size_bytes": f["size_bytes"], "size_human": f["size_human"]} for f in sorted(oversized_list, key=lambda x: -x["size_bytes"])],
            "stale": [{"rel_path": f["rel_path"], "modified_iso": f["modified_iso"], "size_human": f["size_human"]} for f in sorted(stale_list, key=lambda x: x["mtime_epoch"])],
            "unorganized": [{"rel_path": f["rel_path"], "reason": f["unorganized_reason"], "category": f["category"]} for f in unorganized_list],
        },
        "files": files,
    }


def _parse_size_filter(query: str) -> Tuple[Optional[Tuple[str, int]], str]:
    match = re.search(r"([<>]=?)\s*(\d+(?:\.\d+)?)\s*(b|kb|mb|gb)\b", query, re.IGNORECASE)
    if not match:
        return None, query
    op, num_s, unit = match.group(1), match.group(2), match.group(3).lower()
    mult = {"b": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3}[unit]
    cleaned = (query[:match.start()] + " " + query[match.end():]).strip()
    return (op, int(float(num_s) * mult)), cleaned


def search_vault(scan_index: Dict[str, Any], query: str, limit: int = 50) -> Dict[str, Any]:
    raw_query = (query or "").strip()
    if not raw_query:
        return {"query": raw_query, "count": len(scan_index["files"][:limit]), "results": scan_index["files"][:limit]}

    size_filter, working = _parse_size_filter(raw_query)
    raw_tokens = re.findall(r"[a-zA-Z0-9._-]+", working.lower())

    want_categories: set[str] = set()
    want_flags: set[str] = set()
    want_years: set[int] = set()
    want_months: set[int] = set()
    want_exts: set[str] = set()
    keywords: List[str] = []

    for tok in raw_tokens:
        if tok in STOPWORDS:
            continue
        if re.fullmatch(r"(19|20)\d{2}", tok):
            want_years.add(int(tok))
            continue
        if tok in MONTH_NAMES:
            want_months.add(MONTH_NAMES[tok])
            continue
        if tok in ("duplicate", "duplicates", "dupe", "dupes", "redundant"):
            want_flags.add("duplicate")
            continue
        if tok in ("oversized", "large", "big", "heavy", "huge"):
            want_flags.add("oversized")
            continue
        if tok in ("stale", "old", "unused", "aged"):
            want_flags.add("stale")
            continue
        if tok in ("unorganized", "messy", "downloads", "unsorted", "loose"):
            want_flags.add("unorganized")
            continue
        if tok in CATEGORY_SYNONYMS:
            want_categories.add(CATEGORY_SYNONYMS[tok])
            if f".{tok}" in EXT_TO_CATEGORY:
                want_exts.add(f".{tok}")
            continue
        if f".{tok.lstrip('.')}" in EXT_TO_CATEGORY:
            want_exts.add(f".{tok.lstrip('.')}")
            continue
        keywords.append(tok)

    scored: List[Tuple[int, Dict[str, Any]]] = []
    for f in scan_index["files"]:
        score = 0
        reasons: List[str] = []

        # Hard structured filters when explicitly provided
        if size_filter:
            op, limit_b = size_filter
            sz = f["size_bytes"]
            ok = (sz > limit_b) if op == ">" else (sz >= limit_b) if op == ">=" else (sz < limit_b) if op == "<" else (sz <= limit_b)
            if not ok:
                continue
            score += 20
            reasons.append(f"size {op} {format_bytes(limit_b)}")

        if want_years:
            if f["year"] not in want_years:
                continue
            score += 25
            reasons.append(f"year={f['year']}")

        if want_months:
            if f["month"] not in want_months:
                continue
            score += 20
            reasons.append(f"month={f['month']:02d}")

        if want_flags:
            matched_flags = want_flags & set(f["flags"])
            if not matched_flags:
                continue
            score += 30 * len(matched_flags)
            reasons.extend(f"flag:{fl}" for fl in sorted(matched_flags))

        if want_categories and not want_exts:
            if f["category"] not in want_categories:
                continue
            score += 25
            reasons.append(f"category:{f['category']}")
        elif want_exts:
            if f["ext"] not in want_exts and (not want_categories or f["category"] not in want_categories):
                continue
            score += 25
            reasons.append(f"ext:{f['ext']}")

        # Keyword search across name, path, metadata
        if keywords:
            meta_blob = json.dumps(f["metadata"], ensure_ascii=False).lower()
            name_l = f["name"].lower()
            path_l = f["rel_path"].lower()
            kw_hits = 0
            for kw in keywords:
                if kw in name_l:
                    score += 35
                    kw_hits += 1
                    reasons.append(f"filename:'{kw}'")
                elif kw in path_l:
                    score += 20
                    kw_hits += 1
                    reasons.append(f"path:'{kw}'")
                elif kw in meta_blob:
                    score += 18
                    kw_hits += 1
                    reasons.append(f"metadata:'{kw}'")
            if kw_hits == 0:
                continue

        if score == 0:
            continue
        item = dict(f)
        item["match_score"] = score
        item["match_reasons"] = reasons
        scored.append((score, item))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["rel_path"]))
    results = [item for _, item in scored[:limit]]
    return {
        "query": raw_query,
        "parsed_intent": {
            "categories": sorted(want_categories),
            "flags": sorted(want_flags),
            "years": sorted(want_years),
            "months": sorted(want_months),
            "extensions": sorted(want_exts),
            "keywords": keywords,
        },
        "count": len(results),
        "results": results,
    }


# ---------------------------------------------------------------------------
# Deterministic Dry-Run -> Apply -> Rollback Organization Engine
# ---------------------------------------------------------------------------

def _unique_destination(dest: Path, reserved: set[str], root: Path) -> Path:
    candidate = dest
    stem = dest.stem
    suffix = dest.suffix
    counter = 1
    while True:
        rel = candidate.relative_to(root).as_posix()
        if rel not in reserved and not candidate.exists():
            reserved.add(rel)
            return candidate
        candidate = dest.with_name(f"{stem}_{counter}{suffix}")
        counter += 1


def build_organization_plan(
    root_dir: str | Path,
    *,
    quarantine_duplicates: bool = True,
    organize_unorganized: bool = True,
    organize_all_by_category: bool = False,
    oversized_mb: float = 10.0,
    stale_days: int = 180,
) -> Dict[str, Any]:
    """
    Build a deterministic DRY-RUN move plan inside `root_dir`.
    Never deletes files; duplicates are moved to `Archive/Duplicates_Review/`
    for safe human inspection.
    """
    root = Path(root_dir).resolve()
    scan = scan_vault(root, oversized_mb=oversized_mb, stale_days=stale_days)

    duplicate_copies: set[str] = set()
    duplicate_keepers: Dict[str, str] = {}
    for group in scan["duplicate_groups"]:
        for dup in group["duplicates"]:
            duplicate_copies.add(dup)
            duplicate_keepers[dup] = group["keep"]

    reserved_targets: set[str] = {f["rel_path"] for f in scan["files"]}
    operations: List[Dict[str, Any]] = []

    for f in sorted(scan["files"], key=lambda x: x["rel_path"]):
        rel = f["rel_path"]
        # Already inside Archive/ unless specifically quarantining a duplicate copy
        in_archive = rel.startswith("Archive/")
        src_path = root / rel
        target_rel: Optional[str] = None
        reason = ""

        if quarantine_duplicates and rel in duplicate_copies and not rel.startswith("Archive/Duplicates_Review/"):
            dest_dir = root / "Archive" / "Duplicates_Review" / f["sha256"][:8]
            dest = _unique_destination(dest_dir / f["name"], reserved_targets, root)
            target_rel = dest.relative_to(root).as_posix()
            reason = f"Exact SHA-256 duplicate of '{duplicate_keepers[rel]}' (safe quarantine, never deleted)"
        elif (organize_all_by_category or (organize_unorganized and "unorganized" in f["flags"])) and not in_archive:
            cat_folder = f["category"].capitalize()
            if f["category"] in ("photos", "videos"):
                dest_dir = root / "Archive" / cat_folder / f"{f['year']:04d}" / f"{f['month']:02d}"
            else:
                dest_dir = root / "Archive" / cat_folder / f"{f['year']:04d}"
            dest = _unique_destination(dest_dir / f["name"], reserved_targets, root)
            target_rel = dest.relative_to(root).as_posix()
            reason = f"Organize {f['category']} into chronological archive ({f['unorganized_reason'] or 'structured archive'})"

        if target_rel and target_rel != rel:
            operations.append({
                "action": "move",
                "src": rel,
                "dst": target_rel,
                "sha256": f["sha256"],
                "size_bytes": f["size_bytes"],
                "reason": reason,
            })

    canonical_ops = json.dumps(operations, sort_keys=True, separators=(",", ":")).encode("utf-8")
    plan_id = "plan_" + hashlib.sha256(canonical_ops).hexdigest()[:16]

    return {
        "plan_id": plan_id,
        "mode": "dry_run",
        "root": str(root),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "safety_guarantees": {
            "deletes_files": False,
            "sandboxed_to_root": True,
            "supports_rollback": True,
        },
        "options": {
            "quarantine_duplicates": quarantine_duplicates,
            "organize_unorganized": organize_unorganized,
            "organize_all_by_category": organize_all_by_category,
        },
        "summary": {
            "total_moves": len(operations),
            "bytes_reorganized": sum(op["size_bytes"] for op in operations),
            "bytes_reorganized_human": format_bytes(sum(op["size_bytes"] for op in operations)),
            "duplicates_quarantined": sum(1 for op in operations if op["dst"].startswith("Archive/Duplicates_Review/")),
        },
        "operations": operations,
    }


def apply_organization_plan(root_dir: str | Path, plan: Dict[str, Any]) -> Dict[str, Any]:
    """
    Execute a dry-run move plan safely within `root_dir`, writing a verified
    undo journal to `<root>/.vaultguard_journal/<plan_id>.json`.
    """
    root = Path(root_dir).resolve()
    if str(root) != str(Path(plan["root"]).resolve()):
        raise ValueError("Plan root does not match target sandboxed root.")
    operations = plan.get("operations", [])
    if not operations:
        return {"ok": True, "plan_id": plan["plan_id"], "applied_moves": 0, "journal_path": None}

    # Pre-flight verification of EVERY operation before moving a single file
    validated: List[Tuple[Path, Path, Dict[str, Any]]] = []
    for op in operations:
        if op.get("action") != "move":
            raise ValueError(f"Unsupported non-move action refused: {op.get('action')}")
        src = ensure_within_root(root, root / op["src"])
        dst = ensure_within_root(root, root / op["dst"])
        if src.is_symlink() or not src.is_file():
            raise FileNotFoundError(f"Source file missing or symlink refused: {op['src']}")
        if dst.exists():
            raise FileExistsError(f"Destination already exists; refusing overwrite: {op['dst']}")
        actual_sha = sha256_file(src)
        if actual_sha != op["sha256"]:
            raise ValueError(f"SHA-256 changed since dry-run for {op['src']}; re-run plan.")
        validated.append((src, dst, op))

    journal_dir = root / JOURNAL_DIR_NAME
    journal_dir.mkdir(parents=True, exist_ok=True)
    journal_path = journal_dir / f"{plan['plan_id']}.json"

    completed: List[Dict[str, Any]] = []
    created_dirs: List[str] = []

    try:
        for src, dst, op in validated:
            # Track newly created parent directories for clean rollback
            missing_parents: List[Path] = []
            cur = dst.parent
            while cur != root and not cur.exists():
                missing_parents.append(cur)
                cur = cur.parent
            dst.parent.mkdir(parents=True, exist_ok=True)
            for p in reversed(missing_parents):
                rel_p = p.relative_to(root).as_posix()
                if rel_p not in created_dirs:
                    created_dirs.append(rel_p)
            shutil.move(str(src), str(dst))
            completed.append(op)
    except Exception:
        # Roll back partial moves immediately if anything failed mid-flight
        for done in reversed(completed):
            shutil.move(str(root / done["dst"]), str(root / done["src"]))
        raise

    journal = {
        "plan_id": plan["plan_id"],
        "status": "applied",
        "root": str(root),
        "applied_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "rolled_back_at": None,
        "created_dirs": created_dirs,
        "operations": completed,
    }
    journal_path.write_text(json.dumps(journal, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "plan_id": plan["plan_id"],
        "applied_moves": len(completed),
        "journal_path": str(journal_path),
    }


def list_journals(root_dir: str | Path) -> List[Dict[str, Any]]:
    root = Path(root_dir).resolve()
    jdir = root / JOURNAL_DIR_NAME
    if not jdir.exists():
        return []
    items: List[Dict[str, Any]] = []
    for p in sorted(jdir.glob("plan_*.json"), reverse=True):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            items.append({
                "plan_id": data.get("plan_id"),
                "status": data.get("status"),
                "applied_at": data.get("applied_at"),
                "rolled_back_at": data.get("rolled_back_at"),
                "move_count": len(data.get("operations", [])),
            })
        except (OSError, json.JSONDecodeError):
            continue
    return items


def rollback_plan(root_dir: str | Path, plan_id: str) -> Dict[str, Any]:
    """
    Restore every file moved by `plan_id` to its exact original location
    after verifying SHA-256 integrity of each moved file.
    """
    root = Path(root_dir).resolve()
    if not re.fullmatch(r"plan_[a-f0-9]{16}", plan_id):
        raise ValueError(f"Invalid plan_id: {plan_id}")
    journal_path = ensure_within_root(root, root / JOURNAL_DIR_NAME / f"{plan_id}.json")
    if not journal_path.is_file():
        raise FileNotFoundError(f"Undo journal not found for {plan_id}")

    journal = json.loads(journal_path.read_text(encoding="utf-8"))
    if journal.get("status") == "rolled_back":
        return {"ok": True, "plan_id": plan_id, "restored_moves": 0, "already_rolled_back": True}

    ops = journal.get("operations", [])
    # Verify every file before mutating
    to_restore: List[Tuple[Path, Path, Dict[str, Any]]] = []
    for op in reversed(ops):
        dst = ensure_within_root(root, root / op["dst"])
        src = ensure_within_root(root, root / op["src"])
        if not dst.is_file() or dst.is_symlink():
            raise FileNotFoundError(f"Moved file missing during rollback: {op['dst']}")
        if src.exists():
            raise FileExistsError(f"Original path occupied during rollback: {op['src']}")
        if sha256_file(dst) != op["sha256"]:
            raise ValueError(f"SHA-256 mismatch during rollback for {op['dst']}")
        to_restore.append((dst, src, op))

    for dst, src, _ in to_restore:
        src.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(dst), str(src))

    # Remove empty directories created by apply (deepest first)
    for rel_dir in sorted(journal.get("created_dirs", []), key=lambda p: p.count("/"), reverse=True):
        dpath = ensure_within_root(root, root / rel_dir)
        try:
            if dpath.is_dir() and not any(dpath.iterdir()):
                dpath.rmdir()
        except OSError:
            pass

    journal["status"] = "rolled_back"
    journal["rolled_back_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    journal_path.write_text(json.dumps(journal, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "plan_id": plan_id,
        "restored_moves": len(to_restore),
        "already_rolled_back": False,
    }


# ---------------------------------------------------------------------------
# Built-in Demo Vault Seeder (creates realistic NAS files including valid PNG/JPEG+EXIF)
# ---------------------------------------------------------------------------

def _make_minimal_png(width: int, height: int) -> bytes:
    import zlib
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    raw_scanlines = b"".join(b"\x00" + b"\x40\x90\xe0" * width for _ in range(height))
    idat_data = zlib.compress(raw_scanlines)
    idat = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + struct.pack(">I", zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF)
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    return sig + ihdr + idat + iend


def _make_minimal_jpeg_with_exif(width: int, height: int, make: str, model: str, datetime_str: str) -> bytes:
    """Build a valid JPEG header with APP1 EXIF IFD0 and SOF0 dimensions."""
    # Little-endian TIFF header + 3 IFD0 entries (Make, Model, DateTime)
    make_b = make.encode("ascii") + b"\x00"
    model_b = model.encode("ascii") + b"\x00"
    dt_b = datetime_str.encode("ascii") + b"\x00"
    # Header(8) + count(2) + 3*entry(36) + next_ifd(4) = 50 bytes before string payload
    data_start = 50
    off_make = data_start
    off_model = off_make + len(make_b)
    off_dt = off_model + len(model_b)

    tiff = bytearray()
    tiff += b"II" + struct.pack("<HI", 42, 8)
    tiff += struct.pack("<H", 3)
    tiff += struct.pack("<HHII", 0x010F, 2, len(make_b), off_make)
    tiff += struct.pack("<HHII", 0x0110, 2, len(model_b), off_model)
    tiff += struct.pack("<HHII", 0x0132, 2, len(dt_b), off_dt)
    tiff += struct.pack("<I", 0)
    tiff += make_b + model_b + dt_b

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload

    # SOF0 segment: precision(1)=8, height(2), width(2), components(1)=3, 3*3 bytes
    sof_payload = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x01\x03\x11\x01"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof_payload) + 2) + sof_payload
    eoi = b"\xff\xd9"
    return b"\xff\xd8" + app1 + sof0 + eoi


def seed_demo_vault(target_dir: str | Path) -> Path:
    """Populate a realistic sample NAS directory for instant testing and demos."""
    root = Path(target_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(p.name != JOURNAL_DIR_NAME for p in root.iterdir()):
        return root

    (root / "Downloads").mkdir(exist_ok=True)
    (root / "Family_Backups").mkdir(exist_ok=True)
    (root / "Work" / "Q4_Reports").mkdir(parents=True, exist_ok=True)

    kyoto_jpg = _make_minimal_jpeg_with_exif(4032, 3024, "Sony", "ILCE-7M4", "2026:10:14 17:42:10")
    beach_jpg = _make_minimal_jpeg_with_exif(3840, 2160, "Apple", "iPhone 16 Pro", "2026:07:21 19:05:00")
    diagram_png = _make_minimal_png(120, 80)

    # Photos + exact duplicates
    (root / "Downloads" / "IMG_20261014_Kyoto_Sunset.jpg").write_bytes(kyoto_jpg)
    (root / "Family_Backups" / "IMG_20261014_Kyoto_Sunset (1).jpg").write_bytes(kyoto_jpg)
    (root / "Downloads" / "DSC_0842_Okinawa_Beach.jpg").write_bytes(beach_jpg)
    (root / "Downloads" / "Screenshot_2026-11-02_Architecture.png").write_bytes(diagram_png)
    (root / "Work" / "Q4_Reports" / "architecture_diagram.png").write_bytes(diagram_png)

    # Markdown, CSV, JSON, SVG
    (root / "Work" / "Q4_Reports" / "q4_budget_summary.md").write_text(
        "# Q4 2026 NAS Storage & Cloud Cost Reduction\n\n"
        "Migrating creative studio raw archives from cloud buckets to local UGREEN NASync saves $4,800/yr.\n",
        encoding="utf-8",
    )
    (root / "Downloads" / "invoices_2026_final_v2.csv").write_text(
        "invoice_id,vendor,amount_usd,status\n"
        "INV-101,UGREEN NASync,599.00,paid\n"
        "INV-102,Seagate IronWolf 16TB,279.00,paid\n"
        "INV-103,Cloud Backup Cold Tier,89.50,cancelled\n",
        encoding="utf-8",
    )
    (root / "Downloads" / "nas_backup_policy.json").write_text(
        json.dumps({"vault": "family-media", "retention_days": 365, "dedupe": True, "zero_delete": True}, indent=2) + "\n",
        encoding="utf-8",
    )
    (root / "Downloads" / "family_tree_badge.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 120"><title>Family Archive Crest</title><rect width="240" height="120" fill="#1e293b"/></svg>\n',
        encoding="utf-8",
    )
    # Loose stale file at root
    stale_note = root / "old_tax_notes_2023.txt"
    stale_note.write_text("2023 Tax Receipts Archive\nRemember to verify deduplicated PDFs before filing.\n", encoding="utf-8")
    old_ts = dt.datetime(2024, 2, 10, 12, 0, tzinfo=dt.timezone.utc).timestamp()
    os.utime(stale_note, (old_ts, old_ts))

    # Oversized archive (1.2 MB dummy blob if using 1MB threshold in demo, or 11MB? Keep demo light at 120KB or 2MB? Let's make 1.5MB dummy archive for fast scans and pass default 1MB in demo or create clean zip)
    (root / "Downloads" / "raw_camera_dump_backup.bin").write_bytes(b"RAW_CAMERA_FRAME_BLOCK\n" * 60000)

    return root


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="nas_skill.py", description="NAS VaultGuard & Smart Archive Skill CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Read-only scan and storage/duplicate audit")
    p_scan.add_argument("root", help="Vault directory path")
    p_scan.add_argument("--oversized-mb", type=float, default=10.0)
    p_scan.add_argument("--stale-days", type=int, default=180)

    p_search = sub.add_parser("search", help="Natural-language search over indexed NAS files")
    p_search.add_argument("root", help="Vault directory path")
    p_search.add_argument("query", help="Natural-language query")

    p_plan = sub.add_parser("plan", help="Generate dry-run organization plan (read-only)")
    p_plan.add_argument("root", help="Vault directory path")
    p_plan.add_argument("--all", action="store_true", help="Organize all non-Archive files by category/date")
    p_plan.add_argument("--out", help="Optional path to save dry-run plan JSON")

    p_apply = sub.add_parser("apply", help="Apply a saved dry-run plan inside sandboxed root")
    p_apply.add_argument("root", help="Vault directory path")
    p_apply.add_argument("plan_file", help="Path to plan JSON")

    p_rb = sub.add_parser("rollback", help="Roll back an applied plan by plan_id")
    p_rb.add_argument("root", help="Vault directory path")
    p_rb.add_argument("plan_id", help="Plan ID (e.g., plan_...)")

    p_seed = sub.add_parser("demo-seed", help="Create a sample demo NAS vault")
    p_seed.add_argument("root", help="Target directory for sample vault")

    args = parser.parse_args(argv)
    if args.command == "scan":
        print(json.dumps(scan_vault(args.root, oversized_mb=args.oversized_mb, stale_days=args.stale_days), indent=2))
    elif args.command == "search":
        idx = scan_vault(args.root)
        print(json.dumps(search_vault(idx, args.query), indent=2))
    elif args.command == "plan":
        plan = build_organization_plan(args.root, organize_all_by_category=args.all)
        if args.out:
            Path(args.out).write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(plan, indent=2))
    elif args.command == "apply":
        plan = json.loads(Path(args.plan_file).read_text(encoding="utf-8"))
        print(json.dumps(apply_organization_plan(args.root, plan), indent=2))
    elif args.command == "rollback":
        print(json.dumps(rollback_plan(args.root, args.plan_id), indent=2))
    elif args.command == "demo-seed":
        seeded = seed_demo_vault(args.root)
        print(json.dumps({"ok": True, "seeded_root": str(seeded)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
