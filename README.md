# APK Size Analyzer — Android APK/AAB size breakdown, compare & CI size check

A fast, dependency-free command-line tool to **analyze Android APK and AAB app size**: see exactly where every megabyte goes — `classes.dex`, native libraries (`.so`) split by ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`), resources, assets and more — get concrete suggestions to **reduce APK size**, **compare two builds** to find what grew, and **fail CI** when your app size grows past a limit. If you are searching for how to check APK size, analyze an AAB, find large files in an APK, or shrink an Android app before a Play Store release, this is for you.

Works on `.apk`, `.aab` and any plain `.zip`. Python 3.10+, standard library only — nothing to install.

## Features

- **Size breakdown by category** — dex, native-libs, resources (`resources.arsc` + manifest), assets, `res/`, `META-INF`, `kotlin/`, other — with file counts, sizes, % of total, compressed size and compression ratio per category.
- **Native libraries per ABI** — see how much `arm64-v8a` vs `armeabi-v7a` vs `x86_64` vs `x86` each cost you.
- **Largest files and largest directories** (`--top N`).
- **Waste detection with suggestions**: duplicate files (same CRC + size), uncompressed *stored* files that could compress, multiple ABIs bundled in one APK, oversized images, debug symbols / unstripped-looking native libraries, and very large assets that belong in Play Asset Delivery.
- **Compare two APKs** — total delta (bytes and %), per-category deltas, added / removed / changed files, and the biggest growth items.
- **CI size gate** — `compare --fail-if-grows-by 500KB` (or `2MB`, `1048576`, `5%`) exits with code `3` when the new build grows too much.
- **JSON output** (`--json`) on every command for scripts, dashboards and CI artifacts.
- **File listing with filters** — by extension, category and minimum size.
- **Friendly errors** for missing, corrupt or non-zip files, with documented exit codes.
- No extraction, no Android SDK, no dependencies — it reads only the zip central directory, so it is instant even on huge APKs.

## Install / Setup

No dependencies. You only need Python 3.10 or newer:

```bash
git clone https://github.com/kabbo1020/apk-size-analyzer.git
cd apk-size-analyzer
python3 apk_analyzer.py --help
```

Or download just `apk_analyzer.py` and run it anywhere. On Windows use `python` instead of `python3` if needed.

## Usage

### Analyze an APK (default command)

```bash
python3 apk_analyzer.py app-release.apk
python3 apk_analyzer.py analyze app-release.aab --top 30
python3 apk_analyzer.py analyze app-release.apk --no-suggestions
```

Sample output:

```text
APK Size Analysis: app-v1.apk
  Archive size:      13.3 MB (13,902,431 bytes)
  Files:             15
  Uncompressed:      16.8 MB
  Compressed total:  13.3 MB (ratio 0.79)

Breakdown by category
Category     Files      Size  Compressed  % of total  Ratio
-----------  -----  --------  ----------  ----------  -----
native-libs      3   10.3 MB     10.3 MB       61.4%   1.00
dex              2    3.3 MB     10.1 KB       19.9%   0.00
assets           2    1.6 MB      1.5 MB        9.4%   0.97
res              3  833.0 KB    824.6 KB        4.8%   0.99
resources        2  642.6 KB    625.3 KB        3.7%   0.97
kotlin           1  117.2 KB       413 B        0.7%   0.00
meta-inf         2  3.1 KB      1.2 KB        0.0%   0.40

Native libraries by ABI
ABI          Libs    Size  Compressed  % of total
-----------  ----  ------  ----------  ----------
x86_64          1  3.9 MB      3.9 MB       23.3%
arm64-v8a       1  3.6 MB      3.6 MB       21.6%
armeabi-v7a     1  2.8 MB      2.8 MB       16.5%

Largest files (top 8)
    Size  Compressed  Category     File
--------  ----------  -----------  ----------------------------
  3.9 MB      3.9 MB  native-libs  lib/x86_64/libnative.so
  3.6 MB      3.6 MB  native-libs  lib/arm64-v8a/libnative.so
  2.8 MB      2.8 MB  native-libs  lib/armeabi-v7a/libnative.so
  2.3 MB      6.9 KB  dex          classes.dex
  1.5 MB      1.5 MB  assets       assets/intro.mp4
  ...

Suggestions to reduce size
  - [multiple-abis] Native libraries for 3 ABIs (x86_64, arm64-v8a, armeabi-v7a) are bundled together. Ship an Android App Bundle or per-ABI splits so each device downloads only its own ABI.
  - [oversized-image] res/drawable-xxhdpi/hero.png is 800.8 KB. Consider WebP, resizing to the displayed dimensions, or a vector drawable.
  - [large-asset] Asset assets/intro.mp4 is 1.5 MB. If it is rarely used, move it to Play Asset Delivery / on-demand download; if unused, delete it.
```

### Compare two builds

```bash
python3 apk_analyzer.py compare app-v1.apk app-v2.apk
```

```text
Compare: app-v1.apk  ->  app-v2.apk
  Old archive size: 13.3 MB
  New archive size: 13.3 MB
  Delta:            +2.2 KB (+0.02%)

Category deltas (uncompressed)
Category          Old       New      Delta
-----------  --------  --------  ---------
dex            3.3 MB    3.8 MB  +488.3 KB
assets         1.6 MB    1.8 MB  +249.0 KB
...

Added files: 1   Removed files: 1   Changed files: 1

Biggest growth (top 2)
   Growth  Kind     Category  File
---------  -------  --------  -----------------------
+488.3 KB  changed  dex       classes.dex
+293.0 KB  added    assets    assets/new_feature.json
```

### List files with filters

```bash
python3 apk_analyzer.py files app-release.apk --ext .so
python3 apk_analyzer.py files app-release.apk --category assets --min-size 100KB
python3 apk_analyzer.py files app-release.apk --ext png --top 10 --json
```

### JSON output

Every command supports `--json`:

```bash
python3 apk_analyzer.py analyze app-release.apk --json > report.json
```

```json
{
  "file": "app-release.apk",
  "archive_size": 13902431,
  "archive_size_human": "13.3 MB",
  "file_count": 15,
  "uncompressed_total": 17579200,
  "compressed_total": 13900649,
  "overall_compression_ratio": 0.7907,
  "categories": [
    {
      "category": "native-libs",
      "file_count": 3,
      "size": 10813440,
      "size_human": "10.3 MB",
      "compressed_size": 10813440,
      "percent": 61.4,
      "compression_ratio": 1.0
    }
  ],
  "native_abis": [
    { "abi": "arm64-v8a", "file_count": 1, "size": 3800000, "percent": 21.6 }
  ],
  "largest_files": [ ],
  "largest_directories": [ ],
  "suggestions": [ ]
}
```

## Commands and options

| Command | Description |
| --- | --- |
| `analyze <file>` (default) | Full size breakdown of one `.apk` / `.aab` / `.zip` |
| `compare <old> <new>` | Size delta, category deltas, added/removed/changed files |
| `files <file>` | List files inside the archive, largest first |

| Option | Applies to | Description |
| --- | --- | --- |
| `--top N` | all | How many largest files / growth items to show (default 20, `files`: 50) |
| `--json` | all | Machine-readable JSON output |
| `--no-suggestions` | `analyze` | Hide the size-reduction suggestions |
| `--fail-if-grows-by SIZE_OR_%` | `compare` | Exit `3` if growth exceeds e.g. `500KB`, `2MB`, `1048576`, `5%` |
| `--ext .so` | `files` | Only files with this extension |
| `--category dex` | `files` | Only this category: `dex`, `native-libs`, `resources`, `assets`, `res`, `meta-inf`, `kotlin`, `other` |
| `--min-size 100KB` | `files` | Only files at least this big |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (and size gate passed, if set) |
| `1` | File error: missing, corrupt, or not a valid APK/AAB/ZIP |
| `2` | Usage error (bad arguments or bad size value) |
| `3` | `--fail-if-grows-by` size gate exceeded |

## CI usage

Fail a pull request when the APK grows by more than 500 KB, and keep a JSON report as a build artifact:

```bash
# GitHub Actions / any CI shell step
python3 apk_analyzer.py analyze app/build/outputs/apk/release/app-release.apk --json > apk-size.json
python3 apk_analyzer.py compare baseline.apk app/build/outputs/apk/release/app-release.apk \
  --fail-if-grows-by 500KB
```

Because there are no dependencies, this works in any CI image that has Python 3 — no Android SDK or `bundletool` needed for the size check.

## How it works

An APK/AAB is a zip archive. The tool reads only the zip central directory (entry names, uncompressed/compressed sizes, CRCs, compression method), classifies each entry into a category, and aggregates. Nothing is extracted to disk. Duplicate detection groups entries by CRC + size, which finds identical file contents shipped at multiple paths.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

Tests build synthetic APKs (zips) in temporary directories — no binary fixtures needed.

## Keywords

apk size analyzer, android apk size, aab size, analyze apk, apk size breakdown, reduce apk size, shrink android app, app size, android app bundle, dex size, classes.dex, native libraries, .so files, abi, arm64-v8a, armeabi-v7a, x86_64, compare apk, apk diff, ci size check, apk size gate, largest files in apk, duplicate files apk, play store app size, android developer tools, python cli

## License

MIT — see [LICENSE](LICENSE).
