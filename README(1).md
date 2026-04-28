# Sentinel — File Integrity Monitor

A lightweight security tool that detects unauthorized file modifications
using SHA-256 hashing.

---

## Features

- Snapshot any directory into a baseline
- Detect **modified**, **added**, and **removed** files
- JSON reports ready for forensic analysis
- Zero dependencies — pure Python standard library

---

## Usage

### 1. Create a baseline
```bash
python sentinel.py baseline ./target_folder
```
Saves a snapshot to `baseline.json`.

### 2. Scan for changes
```bash
python sentinel.py scan ./target_folder
```

### 3. Scan and save a report
```bash
python sentinel.py scan ./target_folder --save
```
Saves results to `report.json`.

---

## Sample Output

```
=======================================================
  SENTINEL — Integrity Report
  Scanned : 2024-01-15T14:23:01.123456
  Target  : /home/user/target_folder
=======================================================
  Files scanned : 12
  Unchanged     : 9
  Modified      : 1
  Added         : 1
  Removed       : 1
=======================================================

[!] MODIFIED:
    ~ config/settings.cfg

[+] ADDED:
    + scripts/new_tool.sh

[-] REMOVED:
    - logs/old.log
```

---

## Report Schema (`report.json`)

```json
{
  "scanned_at":    "ISO-8601 timestamp",
  "baseline_date": "ISO-8601 timestamp",
  "directory":     "/absolute/path",
  "summary": {
    "total_scanned": 12,
    "unchanged": 9,
    "modified": 1,
    "added": 1,
    "removed": 1
  },
  "modified": ["config/settings.cfg"],
  "added":    ["scripts/new_tool.sh"],
  "removed":  ["logs/old.log"]
}
```

---

## Tech Stack

| Component       | Detail              |
|----------------|----------------------|
| Language        | Python 3.10+        |
| Hashing         | SHA-256 (hashlib)   |
| Storage         | JSON                |
| Dependencies    | None (stdlib only)  |
