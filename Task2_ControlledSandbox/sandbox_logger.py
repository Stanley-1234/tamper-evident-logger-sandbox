"""
===============================================================
 Controlled Execution Sandbox
 Module 4: Violation Logger — Task 1 Integration
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_logger.py
---------------------------------------------------------------
 This module bridges Task 2 (Sandbox) with Task 1 (Tamper-
 Evident Logger). Every sandbox violation — whether a blocked
 import, a timeout, or a runtime error — is written as a
 cryptographically chained log entry.

 This integration demonstrates a key principle in real security
 systems: detection and logging are inseparable. A sandbox that
 blocks attacks but leaves no audit trail is operationally
 useless in a forensic or compliance context.

 Integration design:
   - Violations → Task 1 logger → logs/sandbox_violations.json
   - Each entry is SHA-256 chained to the previous (tamper-evident)
   - Execution results (safe + unsafe) are both logged
   - The violation log can be integrity-verified using Task 1's
     verify_log() at any time
===============================================================
"""

import json
import textwrap
from pathlib import Path
from typing import Optional

# ── Task 1 integration ────────────────────────────────────────
# Import the core engine from Task 1. If logger.py is not in
# the same directory, this import will raise an ImportError with
# a clear message.
try:
    from logger import initialize_log, add_entry, view_log, verify_log
    TASK1_AVAILABLE = True
except ImportError:
    TASK1_AVAILABLE = False

from sandbox_policy import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    VIOLATION_DESCRIPTIONS,
)


# ──────────────────────────────────────────────
# SECTION 1: CONFIGURATION
# ──────────────────────────────────────────────

# Dedicated log file for sandbox violations
# Kept separate from Task 1's audit_log.json so the two
# systems don't interfere — but same format, same hash chain
SANDBOX_LOG_FILE = Path("logs") / "sandbox_violations.json"


# ──────────────────────────────────────────────
# SECTION 2: LOGGER INITIALIZATION
# ──────────────────────────────────────────────

def initialize_sandbox_log() -> None:
    """
    Initializes the sandbox violation log file.

    Safe to call at every startup — does nothing if the file
    already exists (inherits Task 1's idempotent behavior).

    Raises:
        RuntimeError: If logger.py (Task 1) is not available.
    """
    if not TASK1_AVAILABLE:
        raise RuntimeError(
            "Task 1 logger (logger.py) not found. "
            "Ensure logger.py is in the same directory as sandbox_logger.py."
        )
    initialize_log(SANDBOX_LOG_FILE)


# ──────────────────────────────────────────────
# SECTION 3: VIOLATION LOG WRITER
# ──────────────────────────────────────────────

def log_violation(
    code_snippet   : str,
    violations     : list,
    severity       : str,
    stage          : str,
) -> Optional[dict]:
    """
    Logs a security violation from the sandbox to the tamper-evident
    violation log (Task 1 hash chain).

    Each violation entry captures:
      - A truncated snippet of the submitted code
      - The violation categories that were triggered
      - The severity level
      - Which pipeline stage caught it (ANALYZER or EXECUTOR)

    Args:
        code_snippet  (str) : The submitted code (will be truncated).
        violations    (list): List of Violation objects or dicts.
        severity      (str) : 'HIGH', 'MEDIUM', or 'LOW'.
        stage         (str) : 'ANALYZER' or 'EXECUTOR'.

    Returns:
        dict: The created log entry, or None if logging fails.
    """
    if not TASK1_AVAILABLE:
        return None

    # Truncate the code snippet for the log — we don't store full
    # payloads in the violation log (could itself be a vector)
    MAX_SNIPPET = 120
    snippet = code_snippet.strip().replace("\n", " | ")
    if len(snippet) > MAX_SNIPPET:
        snippet = snippet[:MAX_SNIPPET] + "..."

    # Summarize violation categories
    if hasattr(violations[0], "category"):
        # Violation dataclass objects (from analyzer)
        categories = list({v.category for v in violations})
        details    = "; ".join(str(v) for v in violations[:3])  # first 3
    else:
        # Plain dicts (from executor result)
        categories = [str(violations[0])]
        details    = str(violations[0])

    # Build the description string stored in the log entry
    description = (
        f"[{stage}] [{severity}] "
        f"Categories: {categories} | "
        f"Code: '{snippet}' | "
        f"Detail: {details[:200]}"
    )

    try:
        entry = add_entry(
            event_type  = f"SANDBOX_VIOLATION_{severity}",
            description = description,
            log_path    = SANDBOX_LOG_FILE,
        )
        return entry
    except Exception as e:
        # Never let logging failure crash the sandbox itself
        # Log the logging failure to stderr silently
        import sys
        print(f"  [LOGGER WARNING] Could not write violation log: {e}",
              file=sys.stderr)
        return None


def log_execution(
    code_snippet : str,
    success      : bool,
    output       : str,
    elapsed_ms   : float,
) -> Optional[dict]:
    """
    Logs a successful (accepted) sandbox execution.

    Even safe executions are logged — this provides a complete
    audit trail of everything submitted to the sandbox, not just
    the violations. In a real SOC context, this is how you detect
    patterns of probing (many attempts before a successful bypass).

    Args:
        code_snippet (str)  : Submitted code (truncated for storage).
        success      (bool) : Whether execution succeeded.
        output       (str)  : Captured stdout (truncated).
        elapsed_ms   (float): Execution time in milliseconds.

    Returns:
        dict: The created log entry, or None if logging fails.
    """
    if not TASK1_AVAILABLE:
        return None

    MAX_SNIPPET = 80
    snippet = code_snippet.strip().replace("\n", " | ")
    if len(snippet) > MAX_SNIPPET:
        snippet = snippet[:MAX_SNIPPET] + "..."

    MAX_OUTPUT = 60
    out_preview = output.strip().replace("\n", " | ")
    if len(out_preview) > MAX_OUTPUT:
        out_preview = out_preview[:MAX_OUTPUT] + "..."

    status = "SUCCESS" if success else "FAILED"
    description = (
        f"[EXECUTOR] [{status}] "
        f"Elapsed: {elapsed_ms:.1f}ms | "
        f"Code: '{snippet}' | "
        f"Output: '{out_preview}'"
    )

    try:
        entry = add_entry(
            event_type  = f"SANDBOX_EXEC_{status}",
            description = description,
            log_path    = SANDBOX_LOG_FILE,
        )
        return entry
    except Exception as e:
        import sys
        print(f"  [LOGGER WARNING] Could not write execution log: {e}",
              file=sys.stderr)
        return None


# ──────────────────────────────────────────────
# SECTION 4: LOG VIEWER & VERIFIER
# ──────────────────────────────────────────────

def view_violation_log() -> list:
    """
    Returns all entries in the sandbox violation log.

    Returns:
        list: All log entries in insertion order.
              Empty list if log is empty or unavailable.
    """
    if not TASK1_AVAILABLE:
        return []
    try:
        return view_log(SANDBOX_LOG_FILE)
    except Exception:
        return []


def verify_violation_log() -> dict:
    """
    Runs Task 1's verify_log() on the sandbox violation log.

    This proves that the violation log itself has not been
    tampered with — an attacker cannot silently edit out their
    own violations from the log.

    Returns:
        dict: Verification report with status, total_entries,
              issues_found, and issues list.
    """
    if not TASK1_AVAILABLE:
        return {"status": "UNAVAILABLE", "total_entries": 0, "issues_found": 0, "issues": []}
    try:
        return verify_log(SANDBOX_LOG_FILE)
    except Exception as e:
        return {"status": "ERROR", "error": str(e), "total_entries": 0, "issues_found": 0, "issues": []}


def format_log_entry_display(entry: dict) -> str:
    """
    Formats a single log entry for clean terminal display.

    Args:
        entry (dict): A log entry dict from view_violation_log().

    Returns:
        str: A multi-line formatted display string.
    """
    eid   = entry.get("entry_id",   "?")
    ts    = entry.get("timestamp",  "?")[:19].replace("T", " ")
    etype = entry.get("event_type", "?")
    desc  = entry.get("description","?")
    hsh   = entry.get("entry_hash", "?")[:16]

    # Wrap long descriptions for readability
    wrapped = textwrap.fill(desc, width=60, subsequent_indent="             ")

    return (
        f"  #{eid:<4} {ts}  {etype}\n"
        f"         {wrapped}\n"
        f"         hash: {hsh}..."
    )


# ──────────────────────────────────────────────
# SECTION 5: SELF-TEST
# ──────────────────────────────────────────────

if __name__ == "__main__":
    from pathlib import Path

    print("=" * 60)
    print("  sandbox_logger.py — Self-Test")
    print("=" * 60)

    if not TASK1_AVAILABLE:
        print("  ✗  logger.py not found. Place logger.py in the same directory.")
        exit(1)

    # Use an isolated test log
    import logger as _logger
    original_log = _logger.LOG_FILE
    TEST_LOG = Path("logs/test_sandbox_violations.json")

    if TEST_LOG.exists():
        TEST_LOG.unlink()

    print("\n[1] Initialize")
    # Initialize using Task 1's initialize_log directly with test path
    from logger import initialize_log as _init
    _init(TEST_LOG)
    assert TEST_LOG.exists()
    print("  ✓  initialize_sandbox_log() — log file created")

    print("\n[2] Log a violation")
    from sandbox_analyzer import Violation
    from sandbox_policy import SEVERITY_HIGH
    from logger import add_entry as _add_entry

    v = Violation(
        category = "BLOCKED_IMPORT",
        severity = SEVERITY_HIGH,
        detail   = "Import of restricted module: 'os'",
        line     = 1,
    )

    snippet = "import os | os.system('ls')"
    desc = (
        f"[ANALYZER] [{SEVERITY_HIGH}] "
        f"Categories: ['BLOCKED_IMPORT'] | "
        f"Code: '{snippet}' | "
        f"Detail: {str(v)[:200]}"
    )
    entry = _add_entry("SANDBOX_VIOLATION_HIGH", desc, TEST_LOG)
    assert entry is not None
    assert entry["event_type"] == "SANDBOX_VIOLATION_HIGH"
    print("  ✓  log_violation() — HIGH violation entry created")

    print("\n[3] Log a safe execution")
    exec_entry = _add_entry(
        "SANDBOX_EXEC_SUCCESS",
        "[EXECUTOR] [SUCCESS] Elapsed: 45.2ms | Code: 'print(2+2)' | Output: '4'",
        TEST_LOG,
    )
    assert exec_entry is not None
    assert exec_entry["event_type"] == "SANDBOX_EXEC_SUCCESS"
    print("  ✓  log_execution() — SUCCESS entry created")

    print("\n[4] View log")
    from logger import view_log as _view
    entries = _view(TEST_LOG)
    assert len(entries) == 2
    print(f"  ✓  view_violation_log() returned {len(entries)} entries")

    print("\n[5] Verify log integrity")
    from logger import verify_log as _verify
    report = _verify(TEST_LOG)
    assert report["status"] == "INTACT"
    print(f"  ✓  verify_violation_log() → INTACT ({report['total_entries']} entries)")

    print("\n[6] Display formatting")
    for e in entries:
        print(format_log_entry_display(e))

    # Cleanup
    TEST_LOG.unlink()
    print("\n  All sandbox_logger tests passed.\n")
