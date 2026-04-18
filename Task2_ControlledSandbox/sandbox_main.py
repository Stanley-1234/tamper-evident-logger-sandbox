"""
===============================================================
 Controlled Execution Sandbox
 Module 5: CLI Interface
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_main.py
---------------------------------------------------------------
 Entry point for the Controlled Execution Sandbox. Provides a
 menu-driven CLI to submit code, view execution results, inspect
 the violation log, and verify its tamper-evident integrity.

 Pipeline on every submission:
   1. sandbox_analyzer.analyze()  — static analysis (Layer 1)
   2. sandbox_executor.execute()  — restricted execution (Layer 2)
   3. sandbox_logger.*            — tamper-evident logging (Task 1)
===============================================================
"""

import sys
from pathlib import Path

from sandbox_analyzer import analyze
from sandbox_executor import execute
from sandbox_logger  import (
    initialize_sandbox_log,
    log_violation,
    log_execution,
    view_violation_log,
    verify_violation_log,
    format_log_entry_display,
    SANDBOX_LOG_FILE,
)
from sandbox_policy import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    EXECUTION_TIMEOUT_SECONDS,
)


# ──────────────────────────────────────────────
# DISPLAY CONSTANTS
# ──────────────────────────────────────────────

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

SEVERITY_COLORS = {
    SEVERITY_HIGH   : RED,
    SEVERITY_MEDIUM : YELLOW,
    SEVERITY_LOW    : DIM,
}


# ──────────────────────────────────────────────
# SECTION 1: DISPLAY HELPERS
# ──────────────────────────────────────────────

def _banner() -> None:
    print(f"\n{BOLD}{CYAN}{'=' * 58}")
    print("   CONTROLLED EXECUTION SANDBOX")
    print("   Policy-Based Python Sandbox  |  SIU Security Lab")
    print(f"{'=' * 58}{RESET}")
    print(f"\n  {DIM}Defense-in-depth: Static Analysis → Restricted Execution")
    print(f"  All submissions logged to tamper-evident audit chain.{RESET}")


def _menu() -> None:
    print(f"\n{BOLD}  MAIN MENU{RESET}")
    print(f"  {DIM}{'─' * 40}{RESET}")
    print(f"  {CYAN}1{RESET}  Submit code for sandboxed execution")
    print(f"  {CYAN}2{RESET}  View violation log")
    print(f"  {CYAN}3{RESET}  Verify violation log integrity (Task 1)")
    print(f"  {CYAN}4{RESET}  View sandbox security policy")
    print(f"  {CYAN}5{RESET}  Exit")
    print(f"  {DIM}{'─' * 40}{RESET}")


def _divider(width: int = 54) -> None:
    print(f"  {DIM}{'─' * width}{RESET}")


def _section(title: str) -> None:
    print(f"\n{BOLD}  [ {title} ]{RESET}")
    _divider()


# ──────────────────────────────────────────────
# SECTION 2: CODE INPUT
# ──────────────────────────────────────────────

def _collect_code() -> str:
    """
    Collects multi-line Python code from the user.

    The user types their code and signals end-of-input by
    entering a blank line or typing 'END' on its own line.

    Returns:
        str: The collected source code, or empty string if
             the user entered nothing.
    """
    print(f"\n  {DIM}Enter your Python code below.")
    print(f"  Press Enter twice (blank line) or type END to submit.")
    print(f"  Timeout: {EXECUTION_TIMEOUT_SECONDS} seconds.{RESET}\n")

    lines = []
    while True:
        try:
            line = input("  >>> ")
        except EOFError:
            break

        if line.strip() == "END":
            break
        if line.strip() == "" and lines and lines[-1].strip() == "":
            # Two consecutive blank lines = end of input
            break
        lines.append(line)

    return "\n".join(lines).strip()


# ──────────────────────────────────────────────
# SECTION 3: PIPELINE HANDLER
# ──────────────────────────────────────────────

def handle_submit() -> None:
    """
    Handles menu option 1: collect code, run the full
    analysis → execution pipeline, display results, and log.

    Pipeline stages:
      Stage 1 — Static analysis  (sandbox_analyzer)
      Stage 2 — Restricted exec  (sandbox_executor)
      Stage 3 — Tamper-evident logging (sandbox_logger / Task 1)
    """
    _section("SUBMIT CODE")

    code = _collect_code()

    if not code:
        print(f"\n  {YELLOW}[!] No code entered. Returning to menu.{RESET}")
        return

    print(f"\n  {DIM}{'─' * 54}{RESET}")
    print(f"  {CYAN}Stage 1 — Static Analysis{RESET}")

    # ── Stage 1: Analyze ──────────────────────────────────────
    analysis = analyze(code)

    if not analysis.safe:
        # Determine highest severity
        severity = analysis.highest_severity() or SEVERITY_HIGH
        color    = SEVERITY_COLORS.get(severity, RED)

        print(f"\n  {RED}✗  BLOCKED by static analysis{RESET}")
        print(f"  {color}  Severity : {severity}{RESET}")
        print(f"  {color}  Summary  : {analysis.summary}{RESET}")
        print(f"\n  {BOLD}Violations found:{RESET}")

        for v in analysis.violations:
            color = SEVERITY_COLORS.get(v.severity, DIM)
            loc   = f" (line {v.line})" if v.line else ""
            print(f"    {color}[{v.severity}] {v.category}{loc}:{RESET} {v.detail}")

        # Log the violation
        log_violation(
            code_snippet = code,
            violations   = analysis.violations,
            severity     = severity,
            stage        = "ANALYZER",
        )
        print(f"\n  {DIM}Violation logged to tamper-evident audit chain.{RESET}")
        return

    print(f"  {GREEN}✓  Static analysis passed — {len(code.splitlines())} line(s) cleared{RESET}")

    # ── Stage 2: Execute ──────────────────────────────────────
    print(f"\n  {CYAN}Stage 2 — Restricted Execution{RESET}")
    print(f"  {DIM}Running in isolated subprocess with {EXECUTION_TIMEOUT_SECONDS}s timeout...{RESET}")

    result = execute(code)

    if result.success:
        print(f"\n  {GREEN}✓  Execution successful  ({result.elapsed_ms:.1f}ms){RESET}")
        _divider()
        print(f"\n{BOLD}  OUTPUT:{RESET}")
        if result.output.strip():
            for line in result.output.splitlines():
                print(f"    {line}")
        else:
            print(f"    {DIM}(no output){RESET}")

        if result.truncated:
            print(f"\n  {YELLOW}[!] Output truncated at maximum length.{RESET}")

    else:
        violation_type = result.violation or "RUNTIME_ERROR"
        color          = YELLOW if violation_type == "TIMEOUT" else RED
        label          = "TIMEOUT" if violation_type == "TIMEOUT" else "RUNTIME ERROR"

        print(f"\n  {color}✗  Execution {label}{RESET}")
        print(f"  {color}  {result.error}{RESET}")

        if violation_type:
            log_violation(
                code_snippet = code,
                violations   = [result.error],
                severity     = SEVERITY_MEDIUM if violation_type == "TIMEOUT" else SEVERITY_LOW,
                stage        = "EXECUTOR",
            )
            print(f"\n  {DIM}Violation logged to tamper-evident audit chain.{RESET}")
        return

    # ── Stage 3: Log execution ────────────────────────────────
    log_execution(
        code_snippet = code,
        success      = result.success,
        output       = result.output,
        elapsed_ms   = result.elapsed_ms,
    )
    print(f"\n  {DIM}Execution logged to tamper-evident audit chain.{RESET}")


# ──────────────────────────────────────────────
# SECTION 4: LOG VIEWER
# ──────────────────────────────────────────────

def handle_view_log() -> None:
    """
    Handles menu option 2: display all violation log entries
    in a readable format.
    """
    _section("VIOLATION LOG")

    entries = view_violation_log()

    if not entries:
        print(f"  {DIM}No log entries yet.{RESET}")
        return

    print(f"  Total entries: {len(entries)}\n")

    for entry in entries:
        # Color-code by event type
        etype = entry.get("event_type", "")
        if "HIGH" in etype:
            color = RED
        elif "MEDIUM" in etype or "TIMEOUT" in etype:
            color = YELLOW
        elif "SUCCESS" in etype:
            color = GREEN
        else:
            color = DIM

        print(f"{color}{format_log_entry_display(entry)}{RESET}")
        print()

    _divider()
    print(f"  {DIM}Log file: {SANDBOX_LOG_FILE.resolve()}{RESET}")


# ──────────────────────────────────────────────
# SECTION 5: INTEGRITY VERIFIER
# ──────────────────────────────────────────────

def handle_verify_log() -> None:
    """
    Handles menu option 3: run Task 1's verify_log() on the
    sandbox violation log and display the integrity report.
    """
    _section("LOG INTEGRITY VERIFICATION (Task 1 Hash Chain)")

    print(f"  {DIM}Verifying SHA-256 hash chain of violation log...{RESET}\n")

    report = verify_violation_log()
    status = report.get("status", "UNKNOWN")
    total  = report.get("total_entries", 0)
    issues = report.get("issues_found", 0)

    if status == "INTACT":
        print(f"  {GREEN}{BOLD}✓  STATUS: INTACT{RESET}")
        print(f"  All {total} log entries verified — 0 issues.")
        print(f"\n  {DIM}The violation log has not been tampered with.{RESET}")
    elif status == "TAMPERED":
        print(f"  {RED}{BOLD}✗  STATUS: TAMPERED{RESET}")
        print(f"  {total} entries scanned — {issues} issues found.")
        for issue in report.get("issues", []):
            print(f"\n    Entry #{issue['entry_id']} — {issue['tamper_type']}")
            print(f"    {issue['detail']}")
    else:
        print(f"  {YELLOW}  Status: {status}{RESET}")
        if "error" in report:
            print(f"  Error: {report['error']}")


# ──────────────────────────────────────────────
# SECTION 6: POLICY VIEWER
# ──────────────────────────────────────────────

def handle_view_policy() -> None:
    """
    Handles menu option 4: display the active security policy
    so users understand what is and isn't permitted.
    """
    _section("SANDBOX SECURITY POLICY")

    from sandbox_policy import (
        BLOCKED_MODULES, BLOCKED_BUILTINS, BLOCKED_PATTERNS,
        ALLOWED_BUILTINS, EXECUTION_TIMEOUT_SECONDS, MAX_OUTPUT_LENGTH,
    )

    print(f"  {BOLD}Execution Limits{RESET}")
    print(f"    Timeout      : {EXECUTION_TIMEOUT_SECONDS} seconds")
    print(f"    Max output   : {MAX_OUTPUT_LENGTH} characters")
    print(f"    Language     : Python 3 (expressions and scripts)")

    print(f"\n  {BOLD}Blocked Modules ({len(BLOCKED_MODULES)} total){RESET}")
    modules_sorted = sorted(BLOCKED_MODULES)
    row = []
    for m in modules_sorted:
        row.append(m)
        if len(row) == 6:
            print("    " + "  ".join(f"{x:<14}" for x in row))
            row = []
    if row:
        print("    " + "  ".join(f"{x:<14}" for x in row))

    print(f"\n  {BOLD}Blocked Built-ins{RESET}")
    builtins_sorted = sorted(BLOCKED_BUILTINS)
    row = []
    for b in builtins_sorted:
        row.append(b)
        if len(row) == 5:
            print("    " + "  ".join(f"{x:<16}" for x in row))
            row = []
    if row:
        print("    " + "  ".join(f"{x:<16}" for x in row))

    print(f"\n  {BOLD}Allowed Built-ins ({len(ALLOWED_BUILTINS)} total){RESET}")
    allowed_sorted = sorted(str(k) for k in ALLOWED_BUILTINS.keys())
    row = []
    for a in allowed_sorted:
        row.append(a)
        if len(row) == 6:
            print("    " + "  ".join(f"{x:<14}" for x in row))
            row = []
    if row:
        print("    " + "  ".join(f"{x:<14}" for x in row))

    print(f"\n  {DIM}Two-layer defense: Static Analysis (AST) → Restricted exec(){RESET}")
    print(f"  {DIM}Subprocess isolation: process.kill() on timeout{RESET}")
    print(f"  {DIM}All violations logged to SHA-256 hash chain (Task 1 integration){RESET}")


# ──────────────────────────────────────────────
# SECTION 7: MAIN LOOP
# ──────────────────────────────────────────────

def main() -> None:
    """
    Application entry point.

    Initializes the violation log (idempotent) and enters
    the main menu loop until the user chooses to exit.
    """
    _banner()

    print(f"\n  {DIM}Initializing tamper-evident violation log...{RESET}")
    try:
        initialize_sandbox_log()
    except RuntimeError as e:
        print(f"\n  {RED}[ERROR] {e}{RESET}")
        sys.exit(1)

    while True:
        _menu()

        choice = input(f"  {BOLD}Select option (1-5):{RESET} ").strip()

        if choice == "1":
            handle_submit()
        elif choice == "2":
            handle_view_log()
        elif choice == "3":
            handle_verify_log()
        elif choice == "4":
            handle_view_policy()
        elif choice == "5":
            print(f"\n  {DIM}Exiting. Violation log: {SANDBOX_LOG_FILE.resolve()}{RESET}\n")
            sys.exit(0)
        else:
            print(f"\n  {YELLOW}[!] Invalid choice '{choice}'. Enter 1–5.{RESET}")

        input(f"\n  {DIM}Press Enter to return to menu...{RESET}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {DIM}Interrupted. Violation log preserved.{RESET}\n")
        sys.exit(0)
