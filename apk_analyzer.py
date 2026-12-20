#!/usr/bin/env python3
"""APK Size Analyzer — Android APK/AAB size breakdown, compare & CI size check.

Analyze an Android .apk, .aab or plain .zip file: total size, breakdown by
category (dex, native libraries per ABI, resources, assets, res/, META-INF,
kotlin/), largest files/directories, likely size waste with concrete
suggestions to reduce APK size, and a two-file compare mode with an optional
CI gate that fails the build when the app grows too much.

Standard library only. Requires Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field

__version__ = "1.0.0"

KNOWN_ABIS = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips64", "mips")
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
# Extensions that are usually already compressed; storing them uncompressed
# in the archive is normal and not worth flagging.
ALREADY_COMPRESSED_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg",
    ".zip", ".gz", ".xz", ".7z", ".so", ".dex",
}
OVERSIZED_IMAGE_BYTES = 500 * 1024
LARGE_ASSET_BYTES = 1024 * 1024
STORED_FILE_MIN_BYTES = 10 * 1024
LARGE_NATIVE_LIB_BYTES = 5 * 1024 * 1024

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_SIZE_GATE = 3


class ApkError(Exception):
    """Raised for missing, corrupt or non-zip input files."""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def human_size(num_bytes: float) -> str:
    """Format a byte count as a short human-readable string."""
    sign = "-" if num_bytes < 0 else ""
    value = abs(float(num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{sign}{int(value)} B"
            return f"{sign}{value:.1f} {unit}"
        value /= 1024
    return f"{sign}{value:.1f} TB"  # pragma: no cover


_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(b|kb|mb|gb|kib|mib|gib)?\s*$", re.I)
_SIZE_MULTIPLIERS = {
    "b": 1, "kb": 1024, "mb": 1024 ** 2, "gb": 1024 ** 3,
    "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3,
}


def parse_size(text: str) -> int:
    """Parse '1048576', '500KB', '2 MB' or '1.5MB' into a byte count."""
    match = _SIZE_RE.match(str(text))
    if not match:
        raise ValueError(f"invalid size: {text!r} (examples: 1048576, 500KB, 2MB)")
    value = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    return int(value * _SIZE_MULTIPLIERS[unit])


def parse_growth_threshold(text: str) -> tuple[str, float]:
    """Parse a --fail-if-grows-by value: ('percent', 5.0) or ('bytes', n)."""
    cleaned = str(text).strip()
    if cleaned.endswith("%"):
        try:
            return ("percent", float(cleaned[:-1]))
        except ValueError:
            raise ValueError(f"invalid percentage: {text!r} (example: 5%)") from None
    return ("bytes", float(parse_size(cleaned)))


def classify(name: str) -> tuple[str, str | None]:
    """Return (category, abi) for an archive entry name.

    Categories: dex, native-libs, resources, assets, res, meta-inf,
    kotlin, other. ``abi`` is set only for native libraries.
    """
    lower = name.lower()
    base = lower.rsplit("/", 1)[-1]
    if base.endswith(".dex"):
        return ("dex", None)
    parts = lower.split("/")
    if len(parts) >= 3 and parts[0] == "lib" and base.endswith(".so"):
        abi = name.split("/")[1]
        return ("native-libs", abi)
    if lower.startswith("assets/"):
        return ("assets", None)
    if lower.startswith("res/"):
        return ("res", None)
    if lower.startswith("meta-inf/"):
        return ("meta-inf", None)
    if lower.startswith("kotlin/"):
        return ("kotlin", None)
    if base in ("resources.arsc", "androidmanifest.xml"):
        return ("resources", None)
    return ("other", None)


# --------------------------------------------------------------------------
# Core model
# --------------------------------------------------------------------------

@dataclass
class Entry:
    name: str
    size: int                 # uncompressed size
    compressed_size: int
    crc: int
    compress_type: int
    category: str
    abi: str | None = None

    @property
    def ratio(self) -> float:
        """Compressed / uncompressed (1.0 = no compression)."""
        if self.size == 0:
            return 1.0
        return self.compressed_size / self.size

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "size": self.size,
            "size_human": human_size(self.size),
            "compressed_size": self.compressed_size,
            "compressed_size_human": human_size(self.compressed_size),
            "compression_ratio": round(self.ratio, 4),
            "crc": f"{self.crc:08x}",
            "stored": self.compress_type == zipfile.ZIP_STORED,
            "category": self.category,
            "abi": self.abi,
        }


@dataclass
class Analysis:
    path: str
    archive_size: int
    entries: list[Entry] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        return len(self.entries)

    @property
    def uncompressed_total(self) -> int:
        return sum(e.size for e in self.entries)

    @property
    def compressed_total(self) -> int:
        return sum(e.compressed_size for e in self.entries)

    def categories(self) -> list[dict]:
        groups: dict[str, list[Entry]] = defaultdict(list)
        for entry in self.entries:
            groups[entry.category].append(entry)
        total = self.uncompressed_total or 1
        result = []
        for name, items in groups.items():
            size = sum(e.size for e in items)
            compressed = sum(e.compressed_size for e in items)
            result.append({
                "category": name,
                "file_count": len(items),
                "size": size,
                "size_human": human_size(size),
                "compressed_size": compressed,
                "compressed_size_human": human_size(compressed),
                "percent": round(size / total * 100, 2),
                "compression_ratio": round(compressed / size, 4) if size else 1.0,
            })
        result.sort(key=lambda c: c["size"], reverse=True)
        return result

    def native_abis(self) -> list[dict]:
        groups: dict[str, list[Entry]] = defaultdict(list)
        for entry in self.entries:
            if entry.category == "native-libs" and entry.abi:
                groups[entry.abi].append(entry)
        total = self.uncompressed_total or 1
        result = []
        for abi, items in groups.items():
            size = sum(e.size for e in items)
            compressed = sum(e.compressed_size for e in items)
            result.append({
                "abi": abi,
                "file_count": len(items),
                "size": size,
                "size_human": human_size(size),
                "compressed_size": compressed,
                "compressed_size_human": human_size(compressed),
                "percent": round(size / total * 100, 2),
                "compression_ratio": round(compressed / size, 4) if size else 1.0,
                "libraries": sorted(e.name for e in items),
            })
        result.sort(key=lambda a: a["size"], reverse=True)
        return result

    def largest_files(self, top: int = 20) -> list[Entry]:
        return sorted(self.entries, key=lambda e: e.size, reverse=True)[:top]

    def largest_directories(self, top: int = 10) -> list[dict]:
        groups: dict[str, list[Entry]] = defaultdict(list)
        for entry in self.entries:
            directory = entry.name.rsplit("/", 1)[0] if "/" in entry.name else "(root)"
            groups[directory].append(entry)
        total = self.uncompressed_total or 1
        result = []
        for directory, items in groups.items():
            size = sum(e.size for e in items)
            result.append({
                "directory": directory,
                "file_count": len(items),
                "size": size,
                "size_human": human_size(size),
                "compressed_size": sum(e.compressed_size for e in items),
                "percent": round(size / total * 100, 2),
            })
        result.sort(key=lambda d: d["size"], reverse=True)
        return result[:top]

    def suggestions(self) -> list[dict]:
        """Detect likely size waste. Each item is a plain dict."""
        found: list[dict] = []

        # 1. Duplicate file contents (same CRC + size, different paths).
        by_content: dict[tuple[int, int], list[Entry]] = defaultdict(list)
        for entry in self.entries:
            if entry.size > 0:
                by_content[(entry.crc, entry.size)].append(entry)
        for (crc, size), items in sorted(by_content.items(), key=lambda kv: -kv[0][1]):
            if len(items) > 1:
                waste = size * (len(items) - 1)
                found.append({
                    "type": "duplicate-files",
                    "message": (
                        f"{len(items)} identical files ({human_size(size)} each) — "
                        f"keep one copy and reference it to save about {human_size(waste)}."
                    ),
                    "potential_saving_bytes": waste,
                    "files": sorted(e.name for e in items),
                })

        # 2. Stored (uncompressed) files that would probably compress well.
        for entry in sorted(self.entries, key=lambda e: -e.size):
            ext = os.path.splitext(entry.name)[1].lower()
            if (entry.compress_type == zipfile.ZIP_STORED
                    and entry.size >= STORED_FILE_MIN_BYTES
                    and ext not in ALREADY_COMPRESSED_EXTS
                    and entry.name.lower() != "resources.arsc"):
                found.append({
                    "type": "uncompressed-stored",
                    "message": (
                        f"{entry.name} is stored uncompressed ({human_size(entry.size)}). "
                        "If it does not need to be memory-mapped, compressing it "
                        "(e.g. androidResources noCompress / packagingOptions) saves space."
                    ),
                    "potential_saving_bytes": None,
                    "files": [entry.name],
                })

        # 3. Multiple native ABIs in one APK.
        abis = self.native_abis()
        if len(abis) > 1:
            names = ", ".join(a["abi"] for a in abis)
            smallest = min(a["size"] for a in abis)
            found.append({
                "type": "multiple-abis",
                "message": (
                    f"Native libraries for {len(abis)} ABIs ({names}) are bundled together. "
                    "Ship an Android App Bundle or per-ABI splits so each device "
                    "downloads only its own ABI."
                ),
                "potential_saving_bytes": smallest,
                "files": [lib for a in abis for lib in a["libraries"]],
            })

        # 4. Oversized images.
        for entry in sorted(self.entries, key=lambda e: -e.size):
            ext = os.path.splitext(entry.name)[1].lower()
            if ext in IMAGE_EXTS and entry.size >= OVERSIZED_IMAGE_BYTES:
                found.append({
                    "type": "oversized-image",
                    "message": (
                        f"{entry.name} is {human_size(entry.size)}. Consider WebP, "
                        "resizing to the displayed dimensions, or a vector drawable."
                    ),
                    "potential_saving_bytes": None,
                    "files": [entry.name],
                })

        # 5. Debug symbols / very large native libraries.
        for entry in sorted(self.entries, key=lambda e: -e.size):
            lower = entry.name.lower()
            if lower.endswith((".debug", ".sym", ".pdb")) or "/symbols/" in lower:
                found.append({
                    "type": "debug-symbols",
                    "message": (
                        f"{entry.name} ({human_size(entry.size)}) looks like debug symbols — "
                        "keep symbols out of the release APK/AAB and upload them separately."
                    ),
                    "potential_saving_bytes": entry.size,
                    "files": [entry.name],
                })
            elif entry.category == "native-libs" and entry.size >= LARGE_NATIVE_LIB_BYTES:
                found.append({
                    "type": "large-native-lib",
                    "message": (
                        f"{entry.name} is {human_size(entry.size)}. Check it is stripped "
                        "of debug symbols (stripDebugSymbols / -s) in release builds."
                    ),
                    "potential_saving_bytes": None,
                    "files": [entry.name],
                })

        # 6. Very large assets (possibly unused or better delivered on demand).
        for entry in sorted(self.entries, key=lambda e: -e.size):
            if entry.category == "assets" and entry.size >= LARGE_ASSET_BYTES:
                found.append({
                    "type": "large-asset",
                    "message": (
                        f"Asset {entry.name} is {human_size(entry.size)}. If it is rarely "
                        "used, move it to Play Asset Delivery / on-demand download; "
                        "if unused, delete it."
                    ),
                    "potential_saving_bytes": None,
                    "files": [entry.name],
                })

        return found

    def to_dict(self, top: int = 20, include_suggestions: bool = True) -> dict:
        data = {
            "file": self.path,
            "archive_size": self.archive_size,
            "archive_size_human": human_size(self.archive_size),
            "file_count": self.file_count,
            "uncompressed_total": self.uncompressed_total,
            "uncompressed_total_human": human_size(self.uncompressed_total),
            "compressed_total": self.compressed_total,
            "compressed_total_human": human_size(self.compressed_total),
            "overall_compression_ratio": (
                round(self.compressed_total / self.uncompressed_total, 4)
                if self.uncompressed_total else 1.0
            ),
            "categories": self.categories(),
            "native_abis": self.native_abis(),
            "largest_files": [e.to_dict() for e in self.largest_files(top)],
            "largest_directories": self.largest_directories(),
        }
        if include_suggestions:
            data["suggestions"] = self.suggestions()
        return data


def load_archive(path: str) -> Analysis:
    """Read an .apk/.aab/.zip file's central directory (no extraction)."""
    if not os.path.exists(path):
        raise ApkError(f"file not found: {path}")
    if os.path.isdir(path):
        raise ApkError(f"expected a file, got a directory: {path}")
    try:
        archive_size = os.path.getsize(path)
    except OSError as exc:
        raise ApkError(f"cannot read {path}: {exc}") from exc
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except zipfile.BadZipFile:
        raise ApkError(
            f"not a valid APK/AAB/ZIP file (corrupt or wrong format): {path}"
        ) from None
    except OSError as exc:
        raise ApkError(f"cannot read {path}: {exc}") from exc

    entries = []
    for info in infos:
        if info.is_dir():
            continue
        category, abi = classify(info.filename)
        entries.append(Entry(
            name=info.filename,
            size=info.file_size,
            compressed_size=info.compress_size,
            crc=info.CRC,
            compress_type=info.compress_type,
            category=category,
            abi=abi,
        ))
    return Analysis(path=path, archive_size=archive_size, entries=entries)


# --------------------------------------------------------------------------
# Compare
# --------------------------------------------------------------------------

def compare(old: Analysis, new: Analysis, top: int = 20) -> dict:
    old_map = {e.name: e for e in old.entries}
    new_map = {e.name: e for e in new.entries}

    added = [new_map[n] for n in sorted(new_map.keys() - old_map.keys())]
    removed = [old_map[n] for n in sorted(old_map.keys() - new_map.keys())]
    changed = []
    for name in sorted(old_map.keys() & new_map.keys()):
        before, after = old_map[name], new_map[name]
        if before.size != after.size or before.crc != after.crc:
            changed.append({
                "name": name,
                "old_size": before.size,
                "new_size": after.size,
                "delta": after.size - before.size,
                "delta_human": human_size(after.size - before.size),
                "category": after.category,
            })

    growth = (
        [{"name": e.name, "delta": e.size, "kind": "added", "category": e.category}
         for e in added]
        + [{"name": c["name"], "delta": c["delta"], "kind": "changed",
            "category": c["category"]} for c in changed]
    )
    growth = [g for g in growth if g["delta"] > 0]
    growth.sort(key=lambda g: g["delta"], reverse=True)
    for item in growth:
        item["delta_human"] = human_size(item["delta"])

    old_cats = {c["category"]: c for c in old.categories()}
    new_cats = {c["category"]: c for c in new.categories()}
    category_deltas = []
    for name in sorted(old_cats.keys() | new_cats.keys()):
        old_size = old_cats.get(name, {}).get("size", 0)
        new_size = new_cats.get(name, {}).get("size", 0)
        category_deltas.append({
            "category": name,
            "old_size": old_size,
            "new_size": new_size,
            "delta": new_size - old_size,
            "delta_human": human_size(new_size - old_size),
        })
    category_deltas.sort(key=lambda c: abs(c["delta"]), reverse=True)

    total_delta = new.archive_size - old.archive_size
    percent = (total_delta / old.archive_size * 100) if old.archive_size else 0.0
    return {
        "old_file": old.path,
        "new_file": new.path,
        "old_archive_size": old.archive_size,
        "new_archive_size": new.archive_size,
        "archive_delta": total_delta,
        "archive_delta_human": human_size(total_delta),
        "archive_delta_percent": round(percent, 2),
        "old_uncompressed_total": old.uncompressed_total,
        "new_uncompressed_total": new.uncompressed_total,
        "uncompressed_delta": new.uncompressed_total - old.uncompressed_total,
        "category_deltas": category_deltas,
        "added_files": [e.to_dict() for e in sorted(added, key=lambda e: -e.size)],
        "removed_files": [e.to_dict() for e in sorted(removed, key=lambda e: -e.size)],
        "changed_files": sorted(changed, key=lambda c: -abs(c["delta"])),
        "biggest_growth": growth[:top],
    }


def growth_exceeds(result: dict, threshold: tuple[str, float]) -> bool:
    kind, value = threshold
    if kind == "percent":
        return result["archive_delta_percent"] > value
    return result["archive_delta"] > value


# --------------------------------------------------------------------------
# Human-readable rendering
# --------------------------------------------------------------------------

def _table(headers: list[str], rows: list[list[str]], right_align: set[int]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(cells: list[str]) -> str:
        parts = []
        for i, cell in enumerate(cells):
            parts.append(cell.rjust(widths[i]) if i in right_align else cell.ljust(widths[i]))
        return "  ".join(parts).rstrip()

    lines = [fmt(headers), fmt(["-" * w for w in widths])]
    lines.extend(fmt(row) for row in rows)
    return "\n".join(lines)


def render_analysis(analysis: Analysis, top: int = 20,
                    include_suggestions: bool = True) -> str:
    data = analysis.to_dict(top=top, include_suggestions=include_suggestions)
    out = [
        f"APK Size Analysis: {analysis.path}",
        f"  Archive size:      {data['archive_size_human']} ({analysis.archive_size:,} bytes)",
        f"  Files:             {analysis.file_count}",
        f"  Uncompressed:      {data['uncompressed_total_human']}",
        f"  Compressed total:  {data['compressed_total_human']} "
        f"(ratio {data['overall_compression_ratio']:.2f})",
        "",
        "Breakdown by category",
        _table(
            ["Category", "Files", "Size", "Compressed", "% of total", "Ratio"],
            [[c["category"], str(c["file_count"]), c["size_human"],
              c["compressed_size_human"], f"{c['percent']:.1f}%",
              f"{c['compression_ratio']:.2f}"] for c in data["categories"]],
            right_align={1, 2, 3, 4, 5},
        ),
    ]
    if data["native_abis"]:
        out += ["", "Native libraries by ABI", _table(
            ["ABI", "Libs", "Size", "Compressed", "% of total"],
            [[a["abi"], str(a["file_count"]), a["size_human"],
              a["compressed_size_human"], f"{a['percent']:.1f}%"]
             for a in data["native_abis"]],
            right_align={1, 2, 3, 4},
        )]
    out += ["", f"Largest files (top {min(top, analysis.file_count)})", _table(
        ["Size", "Compressed", "Category", "File"],
        [[e["size_human"], e["compressed_size_human"], e["category"], e["name"]]
         for e in data["largest_files"]],
        right_align={0, 1},
    )]
    out += ["", "Largest directories", _table(
        ["Size", "Files", "% of total", "Directory"],
        [[d["size_human"], str(d["file_count"]), f"{d['percent']:.1f}%", d["directory"]]
         for d in data["largest_directories"]],
        right_align={0, 1, 2},
    )]
    if include_suggestions:
        out += ["", "Suggestions to reduce size"]
        if data["suggestions"]:
            for item in data["suggestions"]:
                out.append(f"  - [{item['type']}] {item['message']}")
        else:
            out.append("  No obvious waste detected. Nice and lean!")
    return "\n".join(out)


def render_compare(result: dict, top: int = 20) -> str:
    sign = "+" if result["archive_delta"] > 0 else ""
    out = [
        f"Compare: {result['old_file']}  ->  {result['new_file']}",
        f"  Old archive size: {human_size(result['old_archive_size'])}",
        f"  New archive size: {human_size(result['new_archive_size'])}",
        f"  Delta:            {sign}{result['archive_delta_human']} "
        f"({sign}{result['archive_delta_percent']:.2f}%)",
        "",
        "Category deltas (uncompressed)",
        _table(
            ["Category", "Old", "New", "Delta"],
            [[c["category"], human_size(c["old_size"]), human_size(c["new_size"]),
              ("+" if c["delta"] > 0 else "") + c["delta_human"]]
             for c in result["category_deltas"]],
            right_align={1, 2, 3},
        ),
        "",
        f"Added files: {len(result['added_files'])}   "
        f"Removed files: {len(result['removed_files'])}   "
        f"Changed files: {len(result['changed_files'])}",
    ]
    if result["biggest_growth"]:
        out += ["", f"Biggest growth (top {min(top, len(result['biggest_growth']))})",
                _table(
                    ["Growth", "Kind", "Category", "File"],
                    [[f"+{g['delta_human']}", g["kind"], g["category"], g["name"]]
                     for g in result["biggest_growth"]],
                    right_align={0},
                )]
    if result["removed_files"]:
        out += ["", "Removed files", _table(
            ["Size", "Category", "File"],
            [[e["size_human"], e["category"], e["name"]]
             for e in result["removed_files"][:top]],
            right_align={0},
        )]
    return "\n".join(out)


def render_files(entries: list[Entry], total_matched: int) -> str:
    if not entries:
        return "No files matched the given filters."
    lines = [_table(
        ["Size", "Compressed", "Category", "File"],
        [[human_size(e.size), human_size(e.compressed_size), e.category, e.name]
         for e in entries],
        right_align={0, 1},
    )]
    lines.append(f"\nShowing {len(entries)} of {total_matched} matched file(s), "
                 f"total {human_size(sum(e.size for e in entries))}.")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apk_analyzer.py",
        description="Analyze Android APK/AAB size, compare two builds, "
                    "and gate CI on app-size growth.",
        epilog="Exit codes: 0 = ok, 1 = file error (missing/corrupt/not a zip), "
               "2 = usage error, 3 = --fail-if-grows-by gate exceeded.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="analyze one .apk/.aab/.zip (default)")
    p_analyze.add_argument("file", help="path to .apk, .aab or .zip")
    p_analyze.add_argument("--top", type=int, default=20,
                           help="number of largest files to show (default 20)")
    p_analyze.add_argument("--json", action="store_true", help="JSON output")
    p_analyze.add_argument("--no-suggestions", action="store_true",
                           help="hide the size-reduction suggestions")

    p_compare = sub.add_parser("compare", help="compare two .apk/.aab/.zip files")
    p_compare.add_argument("old", help="old (baseline) file")
    p_compare.add_argument("new", help="new file")
    p_compare.add_argument("--top", type=int, default=20,
                           help="number of biggest-growth items (default 20)")
    p_compare.add_argument("--json", action="store_true", help="JSON output")
    p_compare.add_argument(
        "--fail-if-grows-by", metavar="SIZE_OR_PERCENT", default=None,
        help="exit with code 3 if the new archive grows by more than this, "
             "e.g. 500KB, 2MB, 1048576 or 5%% (for CI)")

    p_files = sub.add_parser("files", help="list files inside an archive")
    p_files.add_argument("file", help="path to .apk, .aab or .zip")
    p_files.add_argument("--ext", default=None,
                         help="only this extension, e.g. .so or png")
    p_files.add_argument("--category", default=None,
                         help="only this category (dex, native-libs, resources, "
                              "assets, res, meta-inf, kotlin, other)")
    p_files.add_argument("--min-size", default=None, metavar="SIZE",
                         help="only files at least this big, e.g. 100KB")
    p_files.add_argument("--top", type=int, default=50,
                         help="max files to show, largest first (default 50)")
    p_files.add_argument("--json", action="store_true", help="JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Default command: `apk_analyzer.py app.apk` means `analyze app.apk`.
    if argv and argv[0] not in ("analyze", "compare", "files", "-h", "--help", "--version"):
        argv.insert(0, "analyze")
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE

    try:
        if args.command == "analyze":
            analysis = load_archive(args.file)
            if args.json:
                print(json.dumps(
                    analysis.to_dict(top=args.top,
                                     include_suggestions=not args.no_suggestions),
                    indent=2))
            else:
                print(render_analysis(analysis, top=args.top,
                                      include_suggestions=not args.no_suggestions))
            return EXIT_OK

        if args.command == "compare":
            result = compare(load_archive(args.old), load_archive(args.new),
                             top=args.top)
            gate_failed = False
            if args.fail_if_grows_by is not None:
                try:
                    threshold = parse_growth_threshold(args.fail_if_grows_by)
                except ValueError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return EXIT_USAGE
                gate_failed = growth_exceeds(result, threshold)
                result["size_gate"] = {
                    "fail_if_grows_by": args.fail_if_grows_by,
                    "passed": not gate_failed,
                }
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(render_compare(result, top=args.top))
                if gate_failed:
                    print(f"\nSIZE GATE FAILED: grew by {result['archive_delta_human']} "
                          f"({result['archive_delta_percent']:.2f}%), "
                          f"limit was {args.fail_if_grows_by}.", file=sys.stderr)
            return EXIT_SIZE_GATE if gate_failed else EXIT_OK

        if args.command == "files":
            analysis = load_archive(args.file)
            entries = list(analysis.entries)
            if args.ext:
                ext = args.ext.lower()
                if not ext.startswith("."):
                    ext = "." + ext
                entries = [e for e in entries
                           if os.path.splitext(e.name)[1].lower() == ext]
            if args.category:
                entries = [e for e in entries if e.category == args.category]
            if args.min_size:
                try:
                    minimum = parse_size(args.min_size)
                except ValueError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return EXIT_USAGE
                entries = [e for e in entries if e.size >= minimum]
            entries.sort(key=lambda e: e.size, reverse=True)
            total_matched = len(entries)
            shown = entries[:args.top]
            if args.json:
                print(json.dumps({
                    "file": args.file,
                    "matched": total_matched,
                    "shown": len(shown),
                    "files": [e.to_dict() for e in shown],
                }, indent=2))
            else:
                print(render_files(shown, total_matched))
            return EXIT_OK
    except ApkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_USAGE  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
