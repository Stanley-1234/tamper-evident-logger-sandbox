"""
===============================================================
 Tamper-Evident Logging System
 Phase 5: CLI Interface
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : main.py
---------------------------------------------------------------
 Entry point for the logging system. Provides a menu-driven
 CLI to add entries, view the log, and run integrity checks.
 All log operations delegate to logger.py (the core engine).
===============================================================
"""

import json
import sys
from pathlib import Path

# Import the entire public API from our core engine (Phase 1–4)
from logger import (
    initialize_log,
    add_entry,
    view_log,
    verify_log,
    LOG_FILE,
    TAMPER_HASH_MISMATCH,
    TAMPER_CHAIN_BREAK,
    TAMPER_ID_GAP,
    TAMPER_ID_DISORDER,
    TAMPER_MISSING_FIELDS,
)


# ──────────────────────────────────────────────
# DISPLAY HELPERS
# ──────────────────────────────────────────────

# ANSI colour codes — work on Linux/macOS terminals and
# Windows 10+ with ANSI enabled. Degrade gracefully if unsupported.
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

# Map tamper type codes to readable labels for display
TAMPER_LABELS = {
    TAMPER_HASH_MISMATCH : "Field Modified",
    TAMPER_CHAIN_BREAK   : "Chain Break",
    TAMPER_ID_GAP        : "Entry Deleted",
    TAMPER_ID_DISORDER   : "Entries Reordered",
    TAMPER_MISSING_FIELDS: "Incomplete Entry",
}


def _banner() -> None:
    """Prints the application header banner."""
    print(f"\n{BOLD}{CYAN}{'=' * 58}")
    print("   TAMPER-EVIDENT AUDIT LOGGING SYSTEM")
    print(f"   SHA-256 Hash Chain  |  SIU Security Lab")
    print(f"{'=' * 58}{RESET}")


def _menu() -> None:
    """Prints the main menu options."""
    print(f"\n{BOLD}  MAIN MENU{RESET}")
    print(f"  {DIM}{'─' * 36}{RESET}")
    print(f"  {CYAN}1{RESET}  Add a new log entry")
    print(f"  {CYAN}2{RESET}  View all log entries")
    print(f"  {CYAN}3{RESET}  Verify log integrity")
    print(f"  {CYAN}4{RESET}  View log file path")
    print(f"  {CYAN}5{RESET}  Exit")
    print(f"  {DIM}{'─' * 36}{RESET}")


def _prompt(label: str, required: bool = True) -> str:
    """
    Prompts the user for input and strips whitespace.

    If 'required' is True and the user enters nothing,
    they are prompted again until a non-empty value is given.
    """
    while True:
        value = input(f"  {label}: ").strip()
        if value or not required:
            return value
        print(f"  {YELLOW}[!] This field cannot be empty. Please try again.{RESET}")


def _divider() -> None:
    print(f"  {DIM}{'─' * 54}{RESET}")


# ──────────────────────────────────────────────
# MENU ACTION HANDLERS
# ──────────────────────────────────────────────

def handle_add_entry() -> None:
    """
    Handles menu option 1: collect event details from the user
    and write a new chained entry to the log.
    """
    print(f"\n{BOLD}  [ ADD NEW LOG ENTRY ]{RESET}")
    _divider()
    print(f"  {DIM}Suggested event types: LOGIN_ATTEMPT, LOGOUT, FILE_ACCESS,{RESET}")
    print(f"  {DIM}USER_CREATED, PERMISSION_CHANGE, SYSTEM_START, ERROR{RESET}")
    _divider()

    event_type  = _prompt("Event Type  ")
    description = _prompt("Description ")

    try:
        entry = add_entry(event_type, description)

        print(f"\n  {GREEN}✓  Entry #{entry['entry_id']} added successfully.{RESET}")
        _divider()
        print(f"  {DIM}entry_id   :{RESET}  {entry['entry_id']}")
        print(f"  {DIM}timestamp  :{RESET}  {entry['timestamp']}")
        print(f"  {DIM}event_type :{RESET}  {entry['event_type']}")
        print(f"  {DIM}description:{RESET}  {entry['description']}")
        print(f"  {DIM}prev_hash  :{RESET}  {entry['prev_hash'][:24]}...")
        print(f"  {DIM}entry_hash :{RESET}  {entry['entry_hash'][:24]}...")

    except (ValueError, FileNotFoundError, IOError) as e:
        print(f"\n  {RED}[ERROR] Could not add entry: {e}{RESET}")


def handle_view_log() -> None:
    """
    Handles menu option 2: load and display all log entries
    in a formatted table.
    """
    print(f"\n{BOLD}  [ ALL LOG ENTRIES ]{RESET}")
    _divider()

    try:
        entries = view_log()
    except (FileNotFoundError, ValueError) as e:
        print(f"  {RED}[ERROR] {e}{RESET}")
        return

    if not entries:
        print(f"  {YELLOW}  The log is currently empty.{RESET}")
        return

    print(f"  {'ID':<5} {'TIMESTAMP (UTC)':<32} {'EVENT TYPE':<20} DESCRIPTION")
    _divider()

    for entry in entries:
        eid   = str(entry.get("entry_id",   "?"))
        ts    = entry.get("timestamp",   "?")[:19].replace("T", " ")
        etype = entry.get("event_type",  "?")[:18]
        desc  = entry.get("description", "?")
        # Truncate long descriptions so the table stays readable
        if len(desc) > 40:
            desc = desc[:37] + "..."
        print(f"  {eid:<5} {ts:<32} {etype:<20} {desc}")

    _divider()
    print(f"  {DIM}Total entries: {len(entries)}{RESET}")


def handle_verify_log() -> None:
    """
    Handles menu option 3: run the full chain integrity check
    and display a structured report of findings.
    """
    print(f"\n{BOLD}  [ LOG INTEGRITY VERIFICATION ]{RESET}")
    _divider()
    print(f"  Running SHA-256 hash chain verification...\n")

    try:
        report = verify_log()
    except (FileNotFoundError, ValueError) as e:
        print(f"  {RED}[ERROR] {e}{RESET}")
        return

    status       = report["status"]
    total        = report["total_entries"]
    issues_found = report["issues_found"]
    issues       = report["issues"]

    # ── Status summary ───────────────────────────────────────
    if status == "INTACT":
        status_display = f"{GREEN}{BOLD}  ✓  STATUS: INTACT{RESET}"
    else:
        status_display = f"{RED}{BOLD}  ✗  STATUS: TAMPERED{RESET}"

    print(status_display)
    print(f"  Entries scanned : {total}")
    print(f"  Issues found    : {issues_found}")
    _divider()

    # ── Issue details ────────────────────────────────────────
    if not issues:
        print(f"  {GREEN}All {total} entries verified successfully.")
        print(f"  No modification, deletion, or reordering detected.{RESET}")
    else:
        print(f"  {RED}{BOLD}  TAMPERING DETECTED — Details Below:{RESET}\n")
        for i, issue in enumerate(issues, start=1):
            label = TAMPER_LABELS.get(issue["tamper_type"], issue["tamper_type"])
            print(f"  {RED}Issue #{i}{RESET}")
            print(f"    Entry ID   : {issue['entry_id']}")
            print(f"    Type       : {label}  ({issue['tamper_type']})")
            print(f"    Detail     : {issue['detail']}")
            print()

    _divider()

    # Offer to export the full JSON report
    export = input(f"\n  Export full JSON report to file? (y/n): ").strip().lower()
    if export == "y":
        _export_report(report)


def _export_report(report: dict) -> None:
    """Saves the verification report to a JSON file in the logs/ directory."""
    from datetime import datetime, timezone
    ts       = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = Path("logs") / f"verification_report_{ts}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"  {GREEN}✓  Report saved to: {out_path.resolve()}{RESET}")


def handle_view_path() -> None:
    """Handles menu option 4: display the active log file path."""
    print(f"\n{BOLD}  [ LOG FILE LOCATION ]{RESET}")
    _divider()
    path = LOG_FILE.resolve()
    exists = "exists ✓" if LOG_FILE.exists() else "NOT FOUND ✗"
    print(f"  Path   : {path}")
    print(f"  Status : {exists}")


# ──────────────────────────────────────────────
# MAIN EVENT LOOP
# ──────────────────────────────────────────────

def main() -> None:
    """
    Application entry point.

    Initializes the log file on startup (idempotent), then
    enters the main menu loop until the user chooses to exit.
    """
    _banner()

    # Initialize log file — safe to call every startup
    # Creates logs/audit_log.json if it doesn't exist yet
    print()
    initialize_log()

    # ── Menu loop ────────────────────────────────────────────
    while True:
        _menu()

        choice = input(f"  {BOLD}Select option (1-5):{RESET} ").strip()

        if choice == "1":
            handle_add_entry()

        elif choice == "2":
            handle_view_log()

        elif choice == "3":
            handle_verify_log()

        elif choice == "4":
            handle_view_path()

        elif choice == "5":
            print(f"\n  {DIM}Exiting. Audit log preserved at: {LOG_FILE.resolve()}{RESET}\n")
            sys.exit(0)

        else:
            print(f"\n  {YELLOW}[!] Invalid choice '{choice}'. Enter a number from 1 to 5.{RESET}")

        # Pause before re-drawing the menu so the user can read output
        input(f"\n  {DIM}Press Enter to return to menu...{RESET}")


# ──────────────────────────────────────────────
# ENTRY POINT GUARD
# ──────────────────────────────────────────────

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Graceful exit on Ctrl+C — never show a raw traceback to the user
        print(f"\n\n  {DIM}Interrupted. Audit log preserved.{RESET}\n")
        sys.exit(0)
