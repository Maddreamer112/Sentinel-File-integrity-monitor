#!/usr/bin/env python3
"""
Sentinel - File Integrity Monitor (FIM)
Detects unauthorized file modifications using SHA-256 hashing.
"""

import os
import sys
import json
import hashlib
import argparse
from datetime import datetime


BASELINE_FILE = "baseline.json"
REPORT_FILE   = "report.json"


# ─── Hashing ────────────────────────────────────────────────────────────────

def hash_file(path: str) -> str | None:
    """Return the SHA-256 hex digest of a file, or None on error."""
    sha256 = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (OSError, PermissionError) as e:
        print(f"  [WARN] Cannot read {path}: {e}")
        return None


def collect_hashes(directory: str) -> dict[str, str]:
    """Walk a directory and return {relative_path: sha256} for every file."""
    hashes: dict[str, str] = {}
    for root, _, files in os.walk(directory):
        for name in files:
            abs_path = os.path.join(root, name)
            rel_path = os.path.relpath(abs_path, directory)
            digest = hash_file(abs_path)
            if digest:
                hashes[rel_path] = digest
    return hashes


# ─── Baseline ───────────────────────────────────────────────────────────────

def create_baseline(directory: str) -> None:
    """Snapshot the directory and save hashes to baseline.json."""
    print(f"[*] Creating baseline for: {directory}")
    hashes = collect_hashes(directory)

    baseline = {
        "created_at": datetime.now().isoformat(),
        "directory": os.path.abspath(directory),
        "files": hashes,
    }
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)

    print(f"[+] Baseline saved  →  {BASELINE_FILE}  ({len(hashes)} files)")


def load_baseline() -> dict:
    """Load an existing baseline or exit with an error."""
    if not os.path.exists(BASELINE_FILE):
        sys.exit(f"[!] No baseline found. Run:  python sentinel.py baseline <dir>")
    with open(BASELINE_FILE) as f:
        return json.load(f)


# ─── Comparison ─────────────────────────────────────────────────────────────

def compare(directory: str) -> dict:
    """Compare the current state of a directory against the saved baseline."""
    baseline = load_baseline()
    old: dict[str, str] = baseline["files"]
    new: dict[str, str] = collect_hashes(directory)

    added    = [p for p in new if p not in old]
    removed  = [p for p in old if p not in new]
    modified = [p for p in old if p in new and old[p] != new[p]]
    ok       = [p for p in old if p in new and old[p] == new[p]]

    return {
        "scanned_at":    datetime.now().isoformat(),
        "baseline_date": baseline["created_at"],
        "directory":     os.path.abspath(directory),
        "summary": {
            "total_scanned": len(new),
            "unchanged":     len(ok),
            "modified":      len(modified),
            "added":         len(added),
            "removed":       len(removed),
        },
        "modified": modified,
        "added":    added,
        "removed":  removed,
    }


# ─── Reporting ──────────────────────────────────────────────────────────────

def print_report(result: dict) -> None:
    """Pretty-print the comparison result to the terminal."""
    s = result["summary"]
    print(f"\n{'='*55}")
    print(f"  SENTINEL — Integrity Report")
    print(f"  Scanned : {result['scanned_at']}")
    print(f"  Target  : {result['directory']}")
    print(f"{'='*55}")
    print(f"  Files scanned : {s['total_scanned']}")
    print(f"  Unchanged     : {s['unchanged']}")
    print(f"  Modified      : {s['modified']}")
    print(f"  Added         : {s['added']}")
    print(f"  Removed       : {s['removed']}")
    print(f"{'='*55}")

    if result["modified"]:
        print("\n[!] MODIFIED:")
        for p in result["modified"]:
            print(f"    ~ {p}")

    if result["added"]:
        print("\n[+] ADDED:")
        for p in result["added"]:
            print(f"    + {p}")

    if result["removed"]:
        print("\n[-] REMOVED:")
        for p in result["removed"]:
            print(f"    - {p}")

    if not any([result["modified"], result["added"], result["removed"]]):
        print("\n[✓] All files are intact. No changes detected.")

    print()


def save_report(result: dict) -> None:
    """Persist the comparison result to report.json."""
    with open(REPORT_FILE, "w") as f:
        json.dump(result, f, indent=2)
    print(f"[+] Report saved  →  {REPORT_FILE}")


# ─── CLI ────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel — lightweight File Integrity Monitor",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # sentinel baseline <dir>
    p_base = sub.add_parser("baseline", help="Create a new integrity baseline")
    p_base.add_argument("directory", help="Directory to snapshot")

    # sentinel scan <dir>
    p_scan = sub.add_parser("scan", help="Scan and compare against baseline")
    p_scan.add_argument("directory", help="Directory to scan")
    p_scan.add_argument("--save", action="store_true", help="Save report to report.json")

    args = parser.parse_args()

    if not os.path.isdir(args.directory):
        sys.exit(f"[!] Not a directory: {args.directory}")

    if args.command == "baseline":
        create_baseline(args.directory)

    elif args.command == "scan":
        result = compare(args.directory)
        print_report(result)
        if args.save:
            save_report(result)


if __name__ == "__main__":
    main()
