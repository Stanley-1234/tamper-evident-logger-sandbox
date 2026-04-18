"""
===============================================================
 Tamper-Evident Logging System
 Phase 6: Tamper Simulation & Attack Demonstration
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : tamper_test.py
---------------------------------------------------------------
 This script simulates three real-world attack scenarios
 against the audit log and proves that verify_log() detects
 each one. It is designed to be run as a standalone demo.

 Attack scenarios covered:
   1. MODIFICATION — An attacker edits a log entry's content
   2. DELETION     — An attacker removes a log entry entirely
   3. REORDERING   — An attacker rearranges log entries

 Run this script directly:
   python tamper_test.py

 Expected outcome: every attack is DETECTED. The final state
 is a restored, verified clean log.
===============================================================
"""

import json
import copy
import sys
from pathlib import Path

# Import the full logging engine
from logger import (
    initialize_log,
    add_entry,
    view_log,
    verify_log,
    load_log,
    save_log,
    LOG_FILE,
    TAMPER_HASH_MISMATCH,
    TAMPER_CHAIN_BREAK,
    TAMPER_ID_GAP,
    TAMPER_ID_DISORDER,
)


# ──────────────────────────────────────────────
# CONFIGURATION
# ──────────────────────────────────────────────

# Use a dedicated test log so we never touch the real audit log
TEST_LOG = Path("logs/tamper_test_log.json")

# ANSI colours for readable terminal output
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"


# ──────────────────────────────────────────────
# DISPLAY HELPERS
# ──────────────────────────────────────────────

def _header(title: str) -> None:
    """Prints a bold section header."""
    print(f"\n{BOLD}{CYAN}{'═' * 58}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'═' * 58}{RESET}")


def _subheader(title: str) -> None:
    """Prints a sub-section separator."""
    print(f"\n{BOLD}  ── {title} ──{RESET}")


def _print_report(report: dict) -> None:
    """
    Prints a formatted summary of a verification report.
    Shows status, issue count, and details of every issue found.
    """
    status = report["status"]
    total  = report["total_entries"]
    found  = report["issues_found"]

    if status == "INTACT":
        status_str = f"{GREEN}{BOLD}INTACT ✓{RESET}"
    else:
        status_str = f"{RED}{BOLD}TAMPERED ✗{RESET}"

    print(f"\n  Status         : {status_str}")
    print(f"  Entries scanned: {total}")
    print(f"  Issues found   : {found}")

    if report["issues"]:
        print(f"\n  {RED}Issues:{RESET}")
        for issue in report["issues"]:
            print(f"\n    Entry ID   : {issue['entry_id']}")
            print(f"    Tamper Type: {issue['tamper_type']}")
            print(f"    Detail     : {issue['detail']}")


def _assert_tampered(report: dict, expected_type: str, label: str) -> None:
    """
    Asserts that the report shows TAMPERED status and contains
    at least one issue of the expected tamper type.

    Prints a clear PASS or FAIL message for each assertion.
    """
    types_found = [i["tamper_type"] for i in report["issues"]]

    if report["status"] == "TAMPERED" and expected_type in types_found:
        print(f"\n  {GREEN}✓  DETECTION CONFIRMED: {label}{RESET}")
        print(f"     Tamper type '{expected_type}' was detected as expected.")
    else:
        print(f"\n  {RED}✗  DETECTION FAILED: {label}{RESET}")
        print(f"     Expected type '{expected_type}' in {types_found}")
        print(f"     Full report: {json.dumps(report, indent=2)}")
        sys.exit(1)   # Hard fail — detection failure is a critical bug


def _assert_intact(report: dict, label: str) -> None:
    """
    Asserts that the report shows INTACT status (0 issues).
    """
    if report["status"] == "INTACT" and report["issues_found"] == 0:
        print(f"\n  {GREEN}✓  VERIFICATION PASSED: {label}{RESET}")
    else:
        print(f"\n  {RED}✗  UNEXPECTED ISSUES FOUND: {label}{RESET}")
        print(f"     {json.dumps(report, indent=2)}")
        sys.exit(1)


# ──────────────────────────────────────────────
# SETUP — Build a clean reference log
# ──────────────────────────────────────────────

def setup_clean_log() -> list:
    """
    Wipes any existing test log and builds a fresh 5-entry chain.
    Returns the list of entry dicts for use in tamper simulations.

    A deep copy of each entry is stored so we can restore the
    original chain after each attack scenario.
    """
    if TEST_LOG.exists():
        TEST_LOG.unlink()

    initialize_log(TEST_LOG)

    entries = []
    events = [
        ("SYSTEM_START",      "Security logging system initialized."),
        ("LOGIN_ATTEMPT",     "User 'admin' logged in from 192.168.1.101."),
        ("FILE_ACCESS",       "Admin read /etc/shadow."),
        ("PERMISSION_CHANGE", "Admin granted root access to user 'deploy'."),
        ("LOGOUT",            "User 'admin' logged out successfully."),
    ]

    print(f"\n  {DIM}Building reference log chain...{RESET}")
    for event_type, description in events:
        entry = add_entry(event_type, description, TEST_LOG)
        entries.append(copy.deepcopy(entry))
        print(f"  {DIM}  + Entry #{entry['entry_id']}: {event_type}{RESET}")

    return entries


def restore_clean_log(original_entries: list) -> None:
    """
    Restores the log file to the exact original clean state.
    Used after each attack scenario to reset for the next test.
    """
    log_data = load_log(TEST_LOG)
    log_data["entries"] = copy.deepcopy(original_entries)
    save_log(log_data, TEST_LOG)


# ──────────────────────────────────────────────
# ATTACK SCENARIO 1: MODIFICATION
# ──────────────────────────────────────────────

def simulate_modification(original_entries: list) -> None:
    """
    Attack: An attacker with file system access opens the JSON log
    and edits the description of entry #2 to cover their tracks.

    Detected by: HASH_MISMATCH
    Mechanism  : The entry's stored entry_hash no longer matches
                 a recomputation of its (now changed) fields.
    """
    _subheader("ATTACK 1: FIELD MODIFICATION")

    print(f"""
  Scenario:
    An attacker edits entry #2 in the JSON file to change the
    login source IP from 192.168.1.101 to 10.10.10.10, attempting
    to falsify the audit trail of a login event.
    """)

    # ── Perform the attack ───────────────────────────────────
    print(f"  {YELLOW}[ATTACK]{RESET} Modifying entry #2 description in the log file...")

    log_data = load_log(TEST_LOG)
    original_desc = log_data["entries"][1]["description"]
    log_data["entries"][1]["description"] = (
        "User 'admin' logged in from 10.10.10.10."   # attacker-modified value
    )
    save_log(log_data, TEST_LOG)

    print(f"  {DIM}  Before: {original_desc}{RESET}")
    print(f"  {DIM}  After : {load_log(TEST_LOG)['entries'][1]['description']}{RESET}")

    # ── Run verification ─────────────────────────────────────
    print(f"\n  {CYAN}[VERIFY]{RESET} Running integrity check...")
    report = verify_log(TEST_LOG)
    _print_report(report)
    _assert_tampered(report, TAMPER_HASH_MISMATCH, "Field modification detected")

    # ── Restore ──────────────────────────────────────────────
    restore_clean_log(original_entries)
    clean_report = verify_log(TEST_LOG)
    _assert_intact(clean_report, "Log restored to clean state")


# ──────────────────────────────────────────────
# ATTACK SCENARIO 2: DELETION
# ──────────────────────────────────────────────

def simulate_deletion(original_entries: list) -> None:
    """
    Attack: An attacker deletes entry #3 (FILE_ACCESS) entirely
    from the log to hide evidence of unauthorized file access.

    Detected by: CHAIN_BREAK and/or ID_GAP
    Mechanism  : Removing entry #3 means entry #4's prev_hash
                 no longer matches entry #2's entry_hash, and
                 the entry_id sequence jumps from 2 to 4.
    """
    _subheader("ATTACK 2: ENTRY DELETION")

    print(f"""
  Scenario:
    An attacker deletes entry #3 (FILE_ACCESS: /etc/shadow) to
    remove evidence of unauthorized file access from the audit log.
    """)

    # ── Perform the attack ───────────────────────────────────
    print(f"  {YELLOW}[ATTACK]{RESET} Deleting entry #3 from the log file...")

    log_data = load_log(TEST_LOG)
    deleted  = log_data["entries"].pop(2)   # index 2 = entry_id 3
    save_log(log_data, TEST_LOG)

    remaining_ids = [e["entry_id"] for e in load_log(TEST_LOG)["entries"]]
    print(f"  {DIM}  Deleted : entry_id={deleted['entry_id']} ({deleted['event_type']}){RESET}")
    print(f"  {DIM}  Remaining IDs: {remaining_ids}{RESET}")

    # ── Run verification ─────────────────────────────────────
    print(f"\n  {CYAN}[VERIFY]{RESET} Running integrity check...")
    report = verify_log(TEST_LOG)
    _print_report(report)

    # Deletion breaks both the chain and the ID sequence
    detected = any(
        i["tamper_type"] in (TAMPER_CHAIN_BREAK, TAMPER_ID_GAP)
        for i in report["issues"]
    )
    if report["status"] == "TAMPERED" and detected:
        print(f"\n  {GREEN}✓  DETECTION CONFIRMED: Entry deletion detected{RESET}")
        print(f"     CHAIN_BREAK and/or ID_GAP detected as expected.")
    else:
        print(f"\n  {RED}✗  DETECTION FAILED{RESET}")
        sys.exit(1)

    # ── Restore ──────────────────────────────────────────────
    restore_clean_log(original_entries)
    clean_report = verify_log(TEST_LOG)
    _assert_intact(clean_report, "Log restored to clean state")


# ──────────────────────────────────────────────
# ATTACK SCENARIO 3: REORDERING
# ──────────────────────────────────────────────

def simulate_reordering(original_entries: list) -> None:
    """
    Attack: An attacker swaps entries #2 and #4 to make it appear
    that the PERMISSION_CHANGE happened before the LOGIN — obscuring
    a privilege escalation sequence.

    Detected by: CHAIN_BREAK and/or ID_DISORDER
    Mechanism  : After the swap, entry #2's prev_hash no longer
                 matches entry #1's entry_hash. The ID sequence is
                 also out of order.
    """
    _subheader("ATTACK 3: ENTRY REORDERING")

    print(f"""
  Scenario:
    An attacker swaps entries #2 (LOGIN) and #4 (PERMISSION_CHANGE)
    to obscure a privilege escalation timeline — making it look like
    the permission change occurred before any login was recorded.
    """)

    # ── Perform the attack ───────────────────────────────────
    print(f"  {YELLOW}[ATTACK]{RESET} Swapping entries #2 and #4 in the log file...")

    log_data = load_log(TEST_LOG)
    entries  = log_data["entries"]

    # Swap index 1 (entry_id=2) and index 3 (entry_id=4)
    entries[1], entries[3] = entries[3], entries[1]
    save_log(log_data, TEST_LOG)

    reordered_ids = [e["entry_id"] for e in load_log(TEST_LOG)["entries"]]
    print(f"  {DIM}  Entry ID order after swap: {reordered_ids}{RESET}")

    # ── Run verification ─────────────────────────────────────
    print(f"\n  {CYAN}[VERIFY]{RESET} Running integrity check...")
    report = verify_log(TEST_LOG)
    _print_report(report)

    detected = any(
        i["tamper_type"] in (TAMPER_CHAIN_BREAK, TAMPER_ID_DISORDER)
        for i in report["issues"]
    )
    if report["status"] == "TAMPERED" and detected:
        print(f"\n  {GREEN}✓  DETECTION CONFIRMED: Entry reordering detected{RESET}")
        print(f"     CHAIN_BREAK and/or ID_DISORDER detected as expected.")
    else:
        print(f"\n  {RED}✗  DETECTION FAILED{RESET}")
        sys.exit(1)

    # ── Restore ──────────────────────────────────────────────
    restore_clean_log(original_entries)
    clean_report = verify_log(TEST_LOG)
    _assert_intact(clean_report, "Log restored to clean state")


# ──────────────────────────────────────────────
# BONUS: MULTI-ATTACK (compound scenario)
# ──────────────────────────────────────────────

def simulate_compound_attack(original_entries: list) -> None:
    """
    Bonus scenario: combines modification AND deletion in one pass —
    simulating a sophisticated attacker who makes multiple changes
    simultaneously to try to obscure their tampering.

    Detected by: Multiple issues in a single report.
    """
    _subheader("BONUS: COMPOUND ATTACK (Modify + Delete)")

    print(f"""
  Scenario:
    A sophisticated attacker both edits entry #2 (to change login IP)
    AND deletes entry #3 (to hide file access) in the same operation.
    """)

    print(f"  {YELLOW}[ATTACK]{RESET} Executing compound modification + deletion...")

    log_data = load_log(TEST_LOG)
    # Modification
    log_data["entries"][1]["description"] = "User 'admin' logged in from 172.16.0.5."
    # Deletion
    log_data["entries"].pop(2)
    save_log(log_data, TEST_LOG)

    print(f"\n  {CYAN}[VERIFY]{RESET} Running integrity check...")
    report = verify_log(TEST_LOG)
    _print_report(report)

    if report["status"] == "TAMPERED" and report["issues_found"] >= 2:
        print(f"\n  {GREEN}✓  DETECTION CONFIRMED: Compound attack detected{RESET}")
        print(f"     {report['issues_found']} separate issues identified.")
    else:
        print(f"\n  {RED}✗  COMPOUND DETECTION INCOMPLETE{RESET}")
        sys.exit(1)

    # ── Restore ──────────────────────────────────────────────
    restore_clean_log(original_entries)
    clean_report = verify_log(TEST_LOG)
    _assert_intact(clean_report, "Log restored to clean state after compound attack")


# ──────────────────────────────────────────────
# FINAL SUMMARY
# ──────────────────────────────────────────────

def print_final_summary(original_entries: list) -> None:
    """
    Prints a final clean verification of the restored log,
    confirming the system is back to a known-good state.
    """
    _subheader("FINAL STATE — Clean Log Verification")

    report  = verify_log(TEST_LOG)
    entries = view_log(TEST_LOG)

    print(f"\n  {'ID':<5} {'EVENT TYPE':<22} {'ENTRY HASH (first 20 chars)...'}")
    print(f"  {'─'*54}")
    for e in entries:
        print(f"  {e['entry_id']:<5} {e['event_type']:<22} {e['entry_hash'][:20]}...")

    print(f"\n  Status : {GREEN}{BOLD}INTACT ✓{RESET}")
    print(f"  Chain  : All {report['total_entries']} entries verified — 0 issues.")


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

def main() -> None:
    """
    Runs all four attack simulation scenarios in sequence:
      1. Field modification
      2. Entry deletion
      3. Entry reordering
      4. Compound attack (modify + delete)

    Each scenario attacks the log, runs verify_log(), asserts
    detection, then restores the log before the next scenario.
    """
    _header("TAMPER-EVIDENT LOG — ATTACK SIMULATION SUITE")

    print(f"""
  This script demonstrates that the SHA-256 hash chain correctly
  detects three distinct classes of log tampering:

    1. Field Modification  — changing entry content
    2. Entry Deletion      — removing entries from the chain
    3. Entry Reordering    — swapping entries to alter timeline
    4. Compound Attack     — combining multiple attack types

  Each attack is performed against the live log file, then
  verify_log() is called to confirm detection.
    """)

    # ── Build clean reference log ────────────────────────────
    _subheader("SETUP — Building Reference Log")
    original_entries = setup_clean_log()

    # Baseline: confirm the freshly built log is clean
    baseline = verify_log(TEST_LOG)
    _assert_intact(baseline, "Baseline — clean log verifies as INTACT")

    print(f"\n  {DIM}Reference chain of {len(original_entries)} entries stored.{RESET}")
    print(f"  {DIM}Each attack will use a fresh copy of this chain.{RESET}")

    # ── Run attack scenarios ─────────────────────────────────
    simulate_modification(original_entries)
    simulate_deletion(original_entries)
    simulate_reordering(original_entries)
    simulate_compound_attack(original_entries)

    # ── Final clean state ────────────────────────────────────
    print_final_summary(original_entries)

    # ── Results summary ──────────────────────────────────────
    _header("SIMULATION COMPLETE — ALL ATTACKS DETECTED")
    print(f"""
  {GREEN}✓  Attack 1 — Field Modification  → HASH_MISMATCH detected
  ✓  Attack 2 — Entry Deletion      → CHAIN_BREAK / ID_GAP detected
  ✓  Attack 3 — Entry Reordering    → CHAIN_BREAK / ID_DISORDER detected
  ✓  Attack 4 — Compound Attack     → Multiple issues detected{RESET}

  The SHA-256 hash chain successfully identified every tampering
  attempt. No modification, deletion, or reordering went undetected.

  {DIM}Test log location: {TEST_LOG.resolve()}{RESET}
    """)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {DIM}Simulation interrupted.{RESET}\n")
        sys.exit(0)
