"""
===============================================================
 Tamper-Evident Logging System
 Phase 1–3: Log Entry Structure, Hash Computation,
             Log File Handling, and Hash-Chain Add
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : logger.py
---------------------------------------------------------------
 Phase 1 — Core entry structure and SHA-256 hash chaining
 Phase 2 — JSON log file: initialization, load, and save
 Phase 3 — add_entry(): chained insertion with auto-ID
 Phase 4 — verify_log(): detect modification, deletion, reorder
===============================================================
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path


# ──────────────────────────────────────────────
# SECTION 1: ENTRY STRUCTURE
# ──────────────────────────────────────────────

def create_log_entry(entry_id: int, event_type: str, description: str, prev_hash: str) -> dict:
    """
    Constructs a single log entry as a dictionary.

    Each entry is cryptographically linked to the previous one
    via prev_hash, forming a tamper-evident chain.

    Args:
        entry_id   (int): Auto-incremented unique ID for this entry.
        event_type (str): Category of the event (e.g., 'LOGIN_ATTEMPT').
        description(str): Human-readable detail about the event.
        prev_hash  (str): SHA-256 hash of the previous log entry.
                          For the first entry (genesis), use '0'.

    Returns:
        dict: A complete log entry with all fields, including entry_hash.
    """

    # Step 1: Capture the current UTC timestamp
    # We use timezone-aware UTC to ensure consistency across systems
    timestamp = datetime.now(timezone.utc).isoformat()

    # Step 2: Assemble the entry fields (WITHOUT entry_hash — see note below)
    entry_data = {
        "entry_id"   : entry_id,
        "timestamp"  : timestamp,
        "event_type" : event_type.upper().strip(),   # Normalize to uppercase
        "description": description.strip(),
        "prev_hash"  : prev_hash,
    }

    # Step 3: Compute the hash of the assembled fields and attach it
    # IMPORTANT: entry_hash is computed AFTER all other fields are set.
    # Including entry_hash inside the data you hash would be circular.
    entry_data["entry_hash"] = compute_hash(entry_data)

    return entry_data


# ──────────────────────────────────────────────
# SECTION 2: HASH COMPUTATION
# ──────────────────────────────────────────────

def compute_hash(entry_data: dict) -> str:
    """
    Computes a SHA-256 hash of a log entry's fields.

    The entry is serialized to a JSON string with sorted keys before
    hashing. This guarantees that the same data always produces the
    same hash, regardless of dictionary insertion order.

    Args:
        entry_data (dict): The log entry fields to hash.
                           Must NOT include the 'entry_hash' key.

    Returns:
        str: A 64-character hexadecimal SHA-256 digest.
    """

    # Exclude 'entry_hash' if it somehow ends up in the dict during verification
    # This makes the function safe to call on both new and existing entries
    fields_to_hash = {k: v for k, v in entry_data.items() if k != "entry_hash"}

    # Serialize to a canonical JSON string
    # sort_keys=True ensures consistent ordering across all Python versions
    # separators=(',', ':') removes whitespace for a compact, consistent representation
    serialized = json.dumps(fields_to_hash, sort_keys=True, separators=(',', ':'))

    # Encode to bytes and compute SHA-256 digest
    raw_bytes = serialized.encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    return digest


# ──────────────────────────────────────────────
# SECTION 3: GENESIS HASH CONSTANT
# ──────────────────────────────────────────────

# The genesis hash is the anchor for the very first log entry.
# It represents "no previous entry" — a defined, fixed starting point.
# Using a hardcoded constant (rather than an empty string) makes this
# explicit and easy to validate during integrity checks.
GENESIS_PREV_HASH = "0" * 64  # 64 zeros — same length as a real SHA-256 digest


# ──────────────────────────────────────────────
# SECTION 4: FILE HANDLER — CONFIGURATION
# ──────────────────────────────────────────────

# Default path for the log file.
# Using pathlib.Path makes this cross-platform (Windows & Linux safe).
# The 'logs/' subdirectory keeps the project folder clean.
LOG_DIR      = Path("logs")
LOG_FILE     = LOG_DIR / "audit_log.json"

# The top-level structure of the JSON log file.
# Keeping metadata separate from entries allows future expansion
# (e.g., adding a log version number or a root hash field).
LOG_SCHEMA = {
    "metadata": {
        "created_at" : None,   # Set on first initialization
        "description": "Tamper-Evident Audit Log — SHA-256 Hash Chain",
        "version"    : "1.0",
    },
    "entries": []              # All log entry dicts live here
}


# ──────────────────────────────────────────────
# SECTION 5: FILE HANDLER — FUNCTIONS
# ──────────────────────────────────────────────

def initialize_log(log_path: Path = LOG_FILE) -> None:
    """
    Creates the log directory and JSON log file if they do not exist.

    This is idempotent — calling it on an existing log does nothing,
    so it is safe to call at every program startup.

    Args:
        log_path (Path): Path to the JSON log file.
                         Defaults to LOG_FILE constant.
    """
    # Create the logs/ directory (and any parents) if missing
    log_path.parent.mkdir(parents=True, exist_ok=True)

    # Only write the schema if the file does not already exist
    # exist_ok pattern: check first, never overwrite live log data
    if not log_path.exists():
        schema = LOG_SCHEMA.copy()
        schema["metadata"] = dict(LOG_SCHEMA["metadata"])  # shallow copy of nested dict
        schema["metadata"]["created_at"] = datetime.now(timezone.utc).isoformat()

        with open(log_path, "w", encoding="utf-8") as f:
            json.dump(schema, f, indent=2, ensure_ascii=False)
        print(f"  [INIT] Log file created at: {log_path.resolve()}")
    else:
        print(f"  [INIT] Existing log file found at: {log_path.resolve()}")


def load_log(log_path: Path = LOG_FILE) -> dict:
    """
    Loads and returns the full log structure from the JSON file.

    Performs basic structural validation to catch corrupt or
    manually broken log files before any operation proceeds.

    Args:
        log_path (Path): Path to the JSON log file.

    Returns:
        dict: The full log structure with 'metadata' and 'entries' keys.

    Raises:
        FileNotFoundError : If the log file does not exist.
        ValueError        : If the file is not valid JSON or
                            is missing required top-level keys.
    """
    if not log_path.exists():
        raise FileNotFoundError(
            f"Log file not found: '{log_path}'. "
            "Run initialize_log() before loading."
        )

    try:
        with open(log_path, "r", encoding="utf-8") as f:
            log_data = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Log file contains invalid JSON: {e}") from e

    # Structural validation — both top-level keys must exist
    if "metadata" not in log_data or "entries" not in log_data:
        raise ValueError(
            "Log file is missing required keys ('metadata', 'entries'). "
            "The file may be corrupted or was not created by this system."
        )

    if not isinstance(log_data["entries"], list):
        raise ValueError(
            "Log 'entries' field must be a list. "
            "The file structure appears to have been modified."
        )

    return log_data


def save_log(log_data: dict, log_path: Path = LOG_FILE) -> None:
    """
    Writes the full log structure back to the JSON file.

    Uses an atomic write pattern: data is written to a temporary
    file first, then renamed into place. This prevents log corruption
    if the process is interrupted mid-write (e.g., power loss).

    Args:
        log_data (dict): The full log structure to persist.
        log_path (Path): Path to the target JSON log file.

    Raises:
        ValueError: If log_data is missing required keys.
    """
    if "metadata" not in log_data or "entries" not in log_data:
        raise ValueError("Cannot save: log_data is missing 'metadata' or 'entries' key.")

    # Atomic write: write to a .tmp file, then replace the real file.
    # If the write fails halfway, the original log is untouched.
    tmp_path = log_path.with_suffix(".tmp")

    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(log_data, f, indent=2, ensure_ascii=False)

        # Atomic rename: on POSIX systems this is guaranteed atomic.
        # On Windows, os.replace() handles the same safely.
        os.replace(tmp_path, log_path)

    except Exception as e:
        # Clean up the temp file if anything went wrong
        if tmp_path.exists():
            tmp_path.unlink()
        raise IOError(f"Failed to save log file: {e}") from e


def get_last_entry(log_data: dict) -> dict | None:
    """
    Returns the last entry in the log, or None if the log is empty.

    Used by add_entry() (Phase 3) to retrieve the prev_hash for
    the next entry without exposing raw list indexing throughout
    the codebase.

    Args:
        log_data (dict): The full log structure.

    Returns:
        dict | None: The last log entry dict, or None if empty.
    """
    entries = log_data.get("entries", [])
    return entries[-1] if entries else None


def get_entry_count(log_data: dict) -> int:
    """
    Returns the total number of entries currently in the log.

    Used by add_entry() to auto-assign the next entry_id.

    Args:
        log_data (dict): The full log structure.

    Returns:
        int: Number of entries in the log.
    """
    return len(log_data.get("entries", []))


# ──────────────────────────────────────────────
# SECTION 6: ADD ENTRY — HASH CHAIN INSERTION
# ──────────────────────────────────────────────

def add_entry(event_type: str, description: str, log_path: Path = LOG_FILE) -> dict:
    """
    Adds a new tamper-evident entry to the end of the log chain.

    This is the primary public API for writing to the log. It:
      1. Loads the current log from disk
      2. Determines the next entry_id (auto-incremented)
      3. Retrieves the prev_hash from the last entry (or GENESIS
         if the log is empty)
      4. Creates and hashes the new entry via create_log_entry()
      5. Appends it to the chain and persists atomically via save_log()

    Args:
        event_type  (str) : Category label for the event.
                            e.g. 'LOGIN_ATTEMPT', 'FILE_ACCESS', 'LOGOUT'
        description (str) : Human-readable detail of the event.
        log_path    (Path): Path to the log file.
                            Defaults to LOG_FILE constant.

    Returns:
        dict: The newly created and persisted log entry.

    Raises:
        FileNotFoundError : If the log file does not exist.
                            Call initialize_log() first.
        ValueError        : If event_type or description are empty.
        IOError           : If the log file cannot be saved.
    """

    # ── Input validation ──────────────────────────────────────
    # Reject blank inputs before touching the log file.
    # Storing empty event types makes logs meaningless and harder
    # to parse during incident investigations.
    if not event_type or not event_type.strip():
        raise ValueError("event_type cannot be empty.")

    if not description or not description.strip():
        raise ValueError("description cannot be empty.")

    # ── Load current log state ────────────────────────────────
    # Always reload from disk before writing.
    # This prevents stale in-memory state from breaking the chain
    # if two operations occur in the same session.
    log_data = load_log(log_path)

    # ── Determine chain anchor ────────────────────────────────
    last_entry = get_last_entry(log_data)

    if last_entry is None:
        # Log is empty — this will be the genesis (first) entry.
        # The genesis entry's prev_hash is the fixed 64-zero constant.
        prev_hash = GENESIS_PREV_HASH
        next_id   = 1
    else:
        # Chain the new entry to the last one using its entry_hash.
        # This is the core of tamper-evidence: any modification to
        # a previous entry changes its hash, which breaks this link.
        prev_hash = last_entry["entry_hash"]
        next_id   = get_entry_count(log_data) + 1

    # ── Create and hash the new entry ────────────────────────
    # create_log_entry() (Phase 1) handles timestamping and
    # SHA-256 computation internally.
    new_entry = create_log_entry(
        entry_id    = next_id,
        event_type  = event_type,
        description = description,
        prev_hash   = prev_hash,
    )

    # ── Append to chain and persist ──────────────────────────
    # Append to the in-memory list, then write the whole structure
    # atomically to disk. Never write partial/incomplete chains.
    log_data["entries"].append(new_entry)
    save_log(log_data, log_path)

    return new_entry


def view_log(log_path: Path = LOG_FILE) -> list:
    """
    Loads and returns all log entries as a list of dicts.

    Convenience wrapper used by the CLI (Phase 5) to display
    the full log without exposing the metadata wrapper.

    Args:
        log_path (Path): Path to the log file.

    Returns:
        list: All log entries in insertion order.
    """
    log_data = load_log(log_path)
    return log_data.get("entries", [])


# ──────────────────────────────────────────────
# SECTION 7: VERIFY LOG — TAMPER DETECTION ENGINE
# ──────────────────────────────────────────────

# Tamper result codes — used in VerificationResult dicts
# to classify exactly what kind of anomaly was detected.
TAMPER_HASH_MISMATCH  = "HASH_MISMATCH"   # Entry fields were modified
TAMPER_CHAIN_BREAK    = "CHAIN_BREAK"     # prev_hash doesn't match predecessor
TAMPER_ID_GAP         = "ID_GAP"          # entry_id sequence has a gap (deletion)
TAMPER_ID_DISORDER    = "ID_DISORDER"     # entry_ids are out of order (reorder)
TAMPER_MISSING_FIELDS = "MISSING_FIELDS"  # Entry is structurally incomplete


# Required fields every valid log entry must carry
REQUIRED_ENTRY_FIELDS = {
    "entry_id", "timestamp", "event_type",
    "description", "prev_hash", "entry_hash"
}


def verify_log(log_path: Path = LOG_FILE) -> dict:
    """
    Scans every entry in the log and verifies the integrity of the
    full hash chain.

    Performs four independent checks on every entry:
      1. STRUCTURAL  — All required fields are present
      2. HASH        — Recomputed hash matches stored entry_hash
                       (detects field modification)
      3. CHAIN       — Entry's prev_hash matches predecessor's entry_hash
                       (detects insertion, reordering, or chain splicing)
      4. SEQUENCE    — entry_id values are sequential with no gaps
                       (detects deletion and reordering by ID)

    Args:
        log_path (Path): Path to the log file to verify.

    Returns:
        dict: A verification report with the following structure:
            {
              "status"          : "INTACT" | "TAMPERED",
              "total_entries"   : int,
              "issues_found"    : int,
              "issues"          : [
                  {
                    "entry_id"   : int | "?",
                    "tamper_type": str,   # one of the TAMPER_ constants
                    "detail"     : str,   # human-readable explanation
                  }, ...
              ]
            }

    Raises:
        FileNotFoundError: If the log file does not exist.
        ValueError       : If the log file is structurally invalid.
    """
    log_data = load_log(log_path)
    entries  = log_data.get("entries", [])
    issues   = []

    # ── Edge case: empty log ──────────────────────────────────
    # An empty log is technically intact — nothing to verify.
    if not entries:
        return _build_report(issues, total=0)

    # ── Verify genesis anchor ─────────────────────────────────
    # The very first entry's prev_hash must equal GENESIS_PREV_HASH.
    # If it doesn't, either the genesis entry was replaced or the
    # chain was rebuilt from scratch with a different anchor.
    first = entries[0]
    if _has_required_fields(first):
        if first.get("prev_hash") != GENESIS_PREV_HASH:
            issues.append(_make_issue(
                entry_id    = first.get("entry_id", "?"),
                tamper_type = TAMPER_CHAIN_BREAK,
                detail      = (
                    f"Entry #1 prev_hash does not match GENESIS_PREV_HASH. "
                    f"Expected: {GENESIS_PREV_HASH[:16]}... "
                    f"Found: {str(first.get('prev_hash',''))[:16]}..."
                )
            ))

    # ── Main verification loop ────────────────────────────────
    for idx, entry in enumerate(entries):

        entry_id_label = entry.get("entry_id", f"index-{idx}")

        # CHECK 1: Structural integrity
        # Verify all required fields exist before attempting any
        # hash or chain computation — avoids KeyError crashes on
        # malformed entries and surfaces the real problem clearly.
        missing = REQUIRED_ENTRY_FIELDS - set(entry.keys())
        if missing:
            issues.append(_make_issue(
                entry_id    = entry_id_label,
                tamper_type = TAMPER_MISSING_FIELDS,
                detail      = f"Entry is missing required fields: {sorted(missing)}"
            ))
            # Cannot perform hash/chain checks without complete fields — skip
            continue

        # CHECK 2: Hash integrity (detects field modification)
        # Recompute the SHA-256 hash from the entry's stored fields
        # and compare it against the stored entry_hash.
        # Any change to any field — even a single character — will
        # produce a completely different hash (avalanche effect).
        recomputed_hash = compute_hash(entry)
        if recomputed_hash != entry["entry_hash"]:
            issues.append(_make_issue(
                entry_id    = entry_id_label,
                tamper_type = TAMPER_HASH_MISMATCH,
                detail      = (
                    f"Hash mismatch at entry #{entry_id_label}. "
                    f"Stored:     {entry['entry_hash'][:20]}... "
                    f"Recomputed: {recomputed_hash[:20]}... "
                    f"One or more fields were modified after this entry was written."
                )
            ))

        # CHECK 3: Chain continuity (detects reordering / insertion)
        # For every entry after the first, verify that its prev_hash
        # equals the entry_hash of the entry directly before it.
        # A mismatch means either entries were swapped, an entry was
        # inserted, or the chain was reconstructed incorrectly.
        if idx > 0:
            predecessor = entries[idx - 1]
            if _has_required_fields(predecessor):
                if entry.get("prev_hash") != predecessor.get("entry_hash"):
                    issues.append(_make_issue(
                        entry_id    = entry_id_label,
                        tamper_type = TAMPER_CHAIN_BREAK,
                        detail      = (
                            f"Chain break between entries "
                            f"#{predecessor.get('entry_id','?')} and "
                            f"#{entry_id_label}. "
                            f"entry['prev_hash'] does not match "
                            f"predecessor['entry_hash']. "
                            f"Entries may have been reordered, inserted, or spliced."
                        )
                    ))

        # CHECK 4: Sequence integrity (detects deletion / reordering by ID)
        # Verify that entry_ids are strictly sequential: 1, 2, 3, ...
        # A gap (e.g. 1, 2, 4) reveals a deleted entry.
        # A disorder (e.g. 1, 3, 2) reveals reordering.
        expected_id = idx + 1
        actual_id   = entry.get("entry_id")

        if actual_id != expected_id:
            if isinstance(actual_id, int) and actual_id > expected_id:
                issues.append(_make_issue(
                    entry_id    = actual_id,
                    tamper_type = TAMPER_ID_GAP,
                    detail      = (
                        f"ID sequence gap at position {idx + 1}. "
                        f"Expected entry_id={expected_id}, found entry_id={actual_id}. "
                        f"One or more entries appear to have been deleted."
                    )
                ))
            else:
                issues.append(_make_issue(
                    entry_id    = entry_id_label,
                    tamper_type = TAMPER_ID_DISORDER,
                    detail      = (
                        f"ID out of order at position {idx + 1}. "
                        f"Expected entry_id={expected_id}, found entry_id={actual_id}. "
                        f"Entries may have been reordered."
                    )
                ))

    return _build_report(issues, total=len(entries))


# ── Private helper functions ──────────────────────────────────

def _has_required_fields(entry: dict) -> bool:
    """Returns True if the entry contains all required fields."""
    return REQUIRED_ENTRY_FIELDS.issubset(set(entry.keys()))


def _make_issue(entry_id, tamper_type: str, detail: str) -> dict:
    """Constructs a single issue record for the verification report."""
    return {
        "entry_id"   : entry_id,
        "tamper_type": tamper_type,
        "detail"     : detail,
    }


def _build_report(issues: list, total: int) -> dict:
    """
    Assembles the final verification report dict.

    Status is INTACT only when zero issues are found.
    """
    return {
        "status"        : "INTACT" if not issues else "TAMPERED",
        "total_entries" : total,
        "issues_found"  : len(issues),
        "issues"        : issues,
    }


# ──────────────────────────────────────────────
# SECTION 8: SELF-TEST (Phases 1–4)
# Runs only when this file is executed directly
# ──────────────────────────────────────────────

if __name__ == "__main__":

    TEST_LOG = Path("logs/test_audit.json")

    print("=" * 60)
    print("  Phases 1-4 — Full Self-Test")
    print("=" * 60)

    if TEST_LOG.exists():
        TEST_LOG.unlink()

    # ── Phase 1 ──────────────────────────────────────────────
    print("\n[1] Hash Computation & Entry Structure")
    _e1 = create_log_entry(1, "SYSTEM_START", "Init.", GENESIS_PREV_HASH)
    _e2 = create_log_entry(2, "LOGIN",        "User login.", _e1["entry_hash"])
    assert _e2["prev_hash"] == _e1["entry_hash"]
    print("  ✓  Hash chain integrity confirmed")
    assert compute_hash(_e1) == _e1["entry_hash"]
    print("  ✓  Hash recomputation correct")

    # ── Phase 2 ──────────────────────────────────────────────
    print("\n[2] Log File — Initialize, Save, Load")
    initialize_log(TEST_LOG)
    assert TEST_LOG.exists()
    print("  ✓  initialize_log() created file")
    log = load_log(TEST_LOG)
    assert "metadata" in log and "entries" in log
    print("  ✓  load_log() schema valid")
    log["entries"] += [_e1, _e2]
    save_log(log, TEST_LOG)
    assert len(load_log(TEST_LOG)["entries"]) == 2
    print("  ✓  save_log() + load_log() round-trip")

    # ── Phase 3 ──────────────────────────────────────────────
    print("\n[3] add_entry() — Chain Insertion")
    TEST_LOG.unlink()
    initialize_log(TEST_LOG)
    e1 = add_entry("SYSTEM_START",  "Logger initialized.",               TEST_LOG)
    e2 = add_entry("LOGIN_ATTEMPT", "User admin login from 10.0.0.1.",   TEST_LOG)
    e3 = add_entry("FILE_ACCESS",   "Admin accessed /etc/passwd.",        TEST_LOG)
    e4 = add_entry("LOGOUT",        "User admin logged out.",             TEST_LOG)
    assert e1["prev_hash"] == GENESIS_PREV_HASH
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e3["prev_hash"] == e2["entry_hash"]
    assert e4["prev_hash"] == e3["entry_hash"]
    print("  ✓  4-entry chain built and verified")
    try:
        add_entry("", "x", TEST_LOG)
    except ValueError:
        print("  ✓  Empty event_type rejected")

    # ── Phase 4 ──────────────────────────────────────────────
    print("\n[4] verify_log() — Tamper Detection")

    # 4a: Clean log → INTACT
    report = verify_log(TEST_LOG)
    assert report["status"] == "INTACT", f"Expected INTACT, got: {report}"
    assert report["issues_found"] == 0
    print("  ✓  Clean log reports INTACT with 0 issues")

    # 4b: Simulate MODIFICATION — edit entry #2 description directly
    raw = load_log(TEST_LOG)
    raw["entries"][1]["description"] = "INJECTED — this was changed by an attacker"
    save_log(raw, TEST_LOG)
    report = verify_log(TEST_LOG)
    assert report["status"] == "TAMPERED"
    types = [i["tamper_type"] for i in report["issues"]]
    assert TAMPER_HASH_MISMATCH in types
    print("  ✓  Field modification detected → HASH_MISMATCH")

    # 4c: Simulate DELETION — remove entry #3 from the list
    raw = load_log(TEST_LOG)
    # Restore #2 first so deletion is the only anomaly
    raw["entries"][1] = e2
    del raw["entries"][2]   # delete entry #3
    save_log(raw, TEST_LOG)
    report = verify_log(TEST_LOG)
    assert report["status"] == "TAMPERED"
    types = [i["tamper_type"] for i in report["issues"]]
    assert TAMPER_CHAIN_BREAK in types or TAMPER_ID_GAP in types
    print("  ✓  Entry deletion detected → CHAIN_BREAK / ID_GAP")

    # 4d: Simulate REORDERING — swap entries #1 and #2
    raw = load_log(TEST_LOG)
    raw["entries"] = [e2, e1, e3, e4]   # intentionally disordered
    save_log(raw, TEST_LOG)
    report = verify_log(TEST_LOG)
    assert report["status"] == "TAMPERED"
    print("  ✓  Entry reordering detected → TAMPERED")

    # 4e: Restore clean log and re-verify
    raw = load_log(TEST_LOG)
    raw["entries"] = [e1, e2, e3, e4]
    save_log(raw, TEST_LOG)
    report = verify_log(TEST_LOG)
    assert report["status"] == "INTACT"
    print("  ✓  Restored log re-verifies as INTACT")

    print("\n[Verification Report — Clean Log]")
    print(json.dumps(verify_log(TEST_LOG), indent=2))

    TEST_LOG.unlink()
    print("\n  All Phases 1-4 checks passed.\n")

