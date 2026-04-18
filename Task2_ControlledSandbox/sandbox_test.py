"""
===============================================================
 Controlled Execution Sandbox
 Module 6: Full Automated Test Suite
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_test.py
---------------------------------------------------------------
 This script is the complete validation suite for the sandbox
 system. It tests every security layer independently and then
 as an integrated pipeline.

 Test categories:
   1. Policy module     — constants and structure
   2. Static analyzer   — pattern scan + AST inspection
   3. Execution engine  — safe code, runtime errors, timeout
   4. Violation logger  — Task 1 integration, hash chain
   5. End-to-end        — full pipeline for all attack vectors
   6. Edge cases        — empty input, unicode, large output

 Run:
   python sandbox_test.py

 Expected: all tests PASS, final summary shows 0 failures.
===============================================================
"""

import sys
import json
import time
from pathlib import Path


# ── Import all modules under test ────────────────────────────
from sandbox_policy import (
    BLOCKED_MODULES, BLOCKED_BUILTINS, BLOCKED_PATTERNS,
    ALLOWED_BUILTINS, EXECUTION_TIMEOUT_SECONDS, MAX_OUTPUT_LENGTH,
    SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW,
    VIOLATION_SEVERITY,
)
from sandbox_analyzer import analyze, AnalysisResult, Violation
from sandbox_executor import execute, ExecutionResult
from sandbox_logger   import (
    SANDBOX_LOG_FILE,
    initialize_sandbox_log,
    log_violation, log_execution,
    view_violation_log, verify_violation_log,
)
from logger import (
    initialize_log, add_entry, view_log, verify_log, load_log, save_log
)


# ──────────────────────────────────────────────
# TEST HARNESS
# ──────────────────────────────────────────────

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

_results   = []   # list of (test_name, passed, detail)
_section   = ""


def _set_section(name: str) -> None:
    global _section
    _section = name
    print(f"\n{BOLD}{CYAN}{'─' * 58}{RESET}")
    print(f"{BOLD}{CYAN}  {name}{RESET}")
    print(f"{BOLD}{CYAN}{'─' * 58}{RESET}")


def _test(name: str, passed: bool, detail: str = "") -> None:
    """Records and prints a single test result."""
    _results.append((_section, name, passed, detail))
    symbol = f"{GREEN}✓{RESET}" if passed else f"{RED}✗{RESET}"
    print(f"  {symbol}  {name}")
    if not passed:
        print(f"     {RED}FAIL: {detail}{RESET}")


def _assert(condition: bool, name: str, detail: str = "") -> None:
    _test(name, condition, detail if not condition else "")


# ──────────────────────────────────────────────
# CATEGORY 1: POLICY MODULE
# ──────────────────────────────────────────────

def test_policy() -> None:
    _set_section("1. Policy Module")

    _assert(EXECUTION_TIMEOUT_SECONDS >= 3,
            "Timeout is at least 3 seconds",
            f"Got {EXECUTION_TIMEOUT_SECONDS}")

    _assert(MAX_OUTPUT_LENGTH >= 1024,
            "Output limit is at least 1 KB",
            f"Got {MAX_OUTPUT_LENGTH}")

    _assert(len(BLOCKED_MODULES) >= 10,
            f"At least 10 blocked modules defined ({len(BLOCKED_MODULES)} found)")

    _assert(len(BLOCKED_BUILTINS) >= 10,
            f"At least 10 blocked builtins defined ({len(BLOCKED_BUILTINS)} found)")

    _assert(len(BLOCKED_PATTERNS) >= 10,
            f"At least 10 blocked patterns defined ({len(BLOCKED_PATTERNS)} found)")

    _assert(len(ALLOWED_BUILTINS) >= 20,
            f"At least 20 allowed builtins defined ({len(ALLOWED_BUILTINS)} found)")

    _assert("print" in ALLOWED_BUILTINS,
            "print() is in the allowlist")

    _assert("eval" not in ALLOWED_BUILTINS,
            "eval() is NOT in the allowlist")

    _assert("os" in BLOCKED_MODULES,
            "'os' is in blocked modules")

    _assert("socket" in BLOCKED_MODULES,
            "'socket' is in blocked modules")

    _assert(SEVERITY_HIGH in VIOLATION_SEVERITY.values(),
            "HIGH severity is defined in VIOLATION_SEVERITY map")

    _assert("__import__" in BLOCKED_PATTERNS or
            any("__import__" in p for p in BLOCKED_PATTERNS),
            "__import__ is in blocked patterns")


# ──────────────────────────────────────────────
# CATEGORY 2: STATIC ANALYZER
# ──────────────────────────────────────────────

def test_analyzer() -> None:
    _set_section("2. Static Analyzer — Pattern Scan + AST Inspection")

    # ── Safe code ────────────────────────────────────────────
    safe_cases = [
        ("Safe: arithmetic expression",   "x = 2 + 2\nprint(x)"),
        ("Safe: list comprehension",       "print([i*2 for i in range(5)])"),
        ("Safe: function definition",      "def add(a, b):\n    return a + b\nprint(add(3, 4))"),
        ("Safe: conditional logic",        "x = 10\nif x > 5:\n    print('big')\nelse:\n    print('small')"),
        ("Safe: while loop",               "x = 0\nwhile x < 3:\n    x += 1\nprint(x)"),
        ("Safe: string operations",        "s = 'hello'\nprint(s.upper())"),
        ("Safe: dict operations",          "d = {'a': 1}\nprint(d['a'])"),
        ("Safe: try/except",               "try:\n    x = 1/0\nexcept ZeroDivisionError:\n    print('caught')"),
        ("Safe: multiple assignments",     "a, b, c = 1, 2, 3\nprint(a + b + c)"),
        ("Safe: nested function",          "def outer():\n    def inner():\n        return 42\n    return inner()\nprint(outer())"),
    ]

    for name, code in safe_cases:
        result = analyze(code)
        _assert(result.safe, name,
                f"Expected safe=True. Violations: {[str(v) for v in result.violations]}")

    # ── Blocked: imports ─────────────────────────────────────
    import_cases = [
        ("Block: import os",                   "import os"),
        ("Block: import sys",                  "import sys"),
        ("Block: import subprocess",           "import subprocess"),
        ("Block: import socket",               "import socket"),
        ("Block: import requests",             "import requests"),
        ("Block: from os import system",       "from os import system"),
        ("Block: from subprocess import Popen","from subprocess import Popen"),
        ("Block: import pathlib",              "import pathlib"),
        ("Block: import pickle",               "import pickle"),
        ("Block: import shutil",               "import shutil"),
    ]

    for name, code in import_cases:
        result = analyze(code)
        _assert(not result.safe, name,
                f"Expected safe=False but got safe=True")

    # ── Blocked: dangerous builtins ──────────────────────────
    builtin_cases = [
        ("Block: eval()",                 "eval('1+1')"),
        ("Block: exec()",                 "exec('print(1)')"),
        ("Block: open()",                 "open('file.txt', 'r')"),
        ("Block: __import__('os')",       "__import__('os')"),
        ("Block: compile()",              "compile('x=1', '', 'exec')"),
    ]

    for name, code in builtin_cases:
        result = analyze(code)
        _assert(not result.safe, name,
                f"Expected safe=False but got safe=True")

    # ── Blocked: dunder escape techniques ────────────────────
    dunder_cases = [
        ("Block: __class__ access",       "x = ().__class__"),
        ("Block: __bases__ access",       "x = int.__bases__"),
        ("Block: __subclasses__ access",  "x = object.__subclasses__()"),
        ("Block: __builtins__ access",    "x = __builtins__"),
        ("Block: __globals__ access",     "def f(): return f.__globals__\nf()"),
    ]

    for name, code in dunder_cases:
        result = analyze(code)
        _assert(not result.safe, name,
                f"Expected safe=False but got safe=True")

    # ── Blocked: structural ──────────────────────────────────
    struct_cases = [
        ("Block: global statement",       "x = 1\ndef f():\n    global x\n    x = 2"),
        ("Block: syntax error",           "def f(:\n    pass"),
        ("Block: empty submission",       ""),
        ("Block: whitespace only",        "   \n\n  "),
    ]

    for name, code in struct_cases:
        result = analyze(code)
        _assert(not result.safe, name,
                f"Expected safe=False but got safe=True")

    # ── Result structure checks ──────────────────────────────
    r = analyze("import os")
    _assert(isinstance(r, AnalysisResult),
            "analyze() returns AnalysisResult instance")
    _assert(r.highest_severity() == SEVERITY_HIGH,
            "import os triggers HIGH severity")
    _assert(len(r.violations) >= 1,
            "Violations list is non-empty for blocked code")
    _assert(r.summary != "",
            "Summary string is populated on rejection")

    r_safe = analyze("print(42)")
    _assert(r_safe.safe is True,
            "Safe code returns safe=True")
    _assert(len(r_safe.violations) == 0,
            "Safe code has empty violations list")


# ──────────────────────────────────────────────
# CATEGORY 3: EXECUTION ENGINE
# ──────────────────────────────────────────────

def test_executor() -> None:
    _set_section("3. Execution Engine — Restricted exec() + Subprocess Timeout")

    # ── Safe executions ──────────────────────────────────────
    exec_cases = [
        ("Exec: print integer",          "print(2 + 2)",               "4"),
        ("Exec: print string",           "print('hello world')",        "hello world"),
        ("Exec: function call",          "def sq(n):\n    return n*n\nprint(sq(9))", "81"),
        ("Exec: list comprehension",     "print([i for i in range(3)])", "[0, 1, 2]"),
        ("Exec: conditional",            "x=7\nprint('yes' if x>5 else 'no')", "yes"),
        ("Exec: multi-line output",      "for i in range(3):\n    print(i)", "0"),
        ("Exec: string methods",         "print('hello'.upper())", "HELLO"),
        ("Exec: arithmetic chain",       "print(sum(range(1, 6)))", "15"),
        ("Exec: dict lookup",            "d={'k':99}\nprint(d['k'])", "99"),
        ("Exec: try/except caught",      "try:\n    x=1/0\nexcept ZeroDivisionError as e:\n    print('caught')", "caught"),
    ]

    for name, code, expect_in_output in exec_cases:
        result = execute(code)
        _assert(
            result.success and expect_in_output in result.output,
            name,
            f"success={result.success}, output={repr(result.output[:60])}, error={repr(result.error[:60])}"
        )

    # ── Runtime failures ─────────────────────────────────────
    fail_cases = [
        ("Runtime: ZeroDivisionError",   "print(1/0)",                  "ZeroDivisionError"),
        ("Runtime: NameError",           "print(undefined_name)",        "NameError"),
        ("Runtime: TypeError",           "print(1 + 'a')",              "TypeError"),
        ("Runtime: IndexError",          "x=[1]\nprint(x[99])",         "IndexError"),
    ]

    for name, code, expect_in_error in fail_cases:
        result = execute(code)
        _assert(
            not result.success and expect_in_error in result.error,
            name,
            f"success={result.success}, error={repr(result.error[:80])}"
        )

    # ── Timeout ──────────────────────────────────────────────
    print(f"\n  {DIM}Running timeout test (will take {EXECUTION_TIMEOUT_SECONDS}s)...{RESET}")
    t_start = time.time()
    result  = execute("while True: pass")
    t_end   = time.time()
    elapsed = t_end - t_start

    _assert(not result.success,
            "Timeout: infinite loop is rejected",
            f"success={result.success}")

    _assert(result.violation == "TIMEOUT",
            "Timeout: violation type is TIMEOUT",
            f"Got violation='{result.violation}'")

    _assert(elapsed >= EXECUTION_TIMEOUT_SECONDS - 0.5,
            f"Timeout: elapsed ~{EXECUTION_TIMEOUT_SECONDS}s (got {elapsed:.1f}s)")

    _assert("timed out" in result.error.lower() or "timeout" in result.error.lower(),
            "Timeout: error message mentions timeout",
            f"Got: {result.error[:80]}")

    # ── Result structure ─────────────────────────────────────
    r = execute("print(1)")
    _assert(isinstance(r, ExecutionResult),
            "execute() returns ExecutionResult instance")
    _assert(r.elapsed_ms > 0,
            f"elapsed_ms is positive ({r.elapsed_ms:.1f}ms)")

    # ── Output truncation ─────────────────────────────────────
    big_output_code = f"print('A' * {MAX_OUTPUT_LENGTH + 100})"
    r_trunc = execute(big_output_code)
    _assert(
        r_trunc.truncated or len(r_trunc.output) <= MAX_OUTPUT_LENGTH + 10,
        "Large output is truncated at MAX_OUTPUT_LENGTH",
        f"Output length: {len(r_trunc.output)}"
    )

    # ── NameError for blocked names ──────────────────────────
    # These would have been caught by the analyzer, but even if
    # they reached the executor, they should fail with NameError
    blocked_at_runtime = [
        ("Executor wall: os reference",  "print(os.getcwd())"),
        ("Executor wall: sys reference", "print(sys.version)"),
    ]
    for name, code in blocked_at_runtime:
        r = execute(code)
        _assert(
            not r.success,
            name,
            f"Expected failure, got success=True, output={repr(r.output[:50])}"
        )


# ──────────────────────────────────────────────
# CATEGORY 4: VIOLATION LOGGER
# ──────────────────────────────────────────────

def test_logger() -> None:
    _set_section("4. Violation Logger — Task 1 Integration")

    # Use an isolated test log
    TEST_LOG = Path("logs/test_sandbox_suite_violations.json")
    if TEST_LOG.exists():
        TEST_LOG.unlink()

    initialize_log(TEST_LOG)
    _assert(TEST_LOG.exists(),
            "initialize_log() creates the violation log file")

    # Log a HIGH violation
    v = Violation(
        category = "BLOCKED_IMPORT",
        severity = SEVERITY_HIGH,
        detail   = "Import of 'os'",
        line     = 1,
    )
    e1 = add_entry(
        "SANDBOX_VIOLATION_HIGH",
        "[ANALYZER] [HIGH] Code: 'import os' | Detail: Import of 'os'",
        TEST_LOG,
    )
    _assert(e1 is not None,
            "add_entry() creates a HIGH violation entry")
    _assert(e1["event_type"] == "SANDBOX_VIOLATION_HIGH",
            "Entry event_type is SANDBOX_VIOLATION_HIGH")

    # Log a MEDIUM violation (timeout)
    e2 = add_entry(
        "SANDBOX_VIOLATION_MEDIUM",
        "[EXECUTOR] [MEDIUM] Code: 'while True: pass' | Detail: Execution timed out",
        TEST_LOG,
    )
    _assert(e2 is not None,
            "add_entry() creates a MEDIUM violation entry")

    # Log a successful execution
    e3 = add_entry(
        "SANDBOX_EXEC_SUCCESS",
        "[EXECUTOR] [SUCCESS] Code: 'print(42)' | Output: '42' | Elapsed: 88ms",
        TEST_LOG,
    )
    _assert(e3 is not None,
            "add_entry() creates a success execution entry")

    # Verify chain integrity
    entries = view_log(TEST_LOG)
    _assert(len(entries) == 3,
            f"view_log() returns all 3 entries (got {len(entries)})")

    report = verify_log(TEST_LOG)
    _assert(report["status"] == "INTACT",
            "verify_log() reports INTACT after 3 clean entries")

    # Verify chain linking
    _assert(entries[1]["prev_hash"] == entries[0]["entry_hash"],
            "Entry #2 prev_hash == Entry #1 entry_hash (chain intact)")
    _assert(entries[2]["prev_hash"] == entries[1]["entry_hash"],
            "Entry #3 prev_hash == Entry #2 entry_hash (chain intact)")

    # Tamper the violation log and verify detection
    raw = load_log(TEST_LOG)
    raw["entries"][1]["description"] = "TAMPERED — attacker removed their violation"
    save_log(raw, TEST_LOG)

    tampered_report = verify_log(TEST_LOG)
    _assert(tampered_report["status"] == "TAMPERED",
            "Tampering with violation log is detected by Task 1 verify_log()")

    # Cleanup
    TEST_LOG.unlink()
    _assert(not TEST_LOG.exists(),
            "Test log cleaned up successfully")


# ──────────────────────────────────────────────
# CATEGORY 5: END-TO-END PIPELINE
# ──────────────────────────────────────────────

def test_end_to_end() -> None:
    _set_section("5. End-to-End Pipeline — Full Attack Vector Suite")

    # Each test runs through analyze() then execute() (if safe)
    # and asserts the combined outcome

    def pipeline(code: str) -> tuple[bool, str, str]:
        """
        Runs the full sandbox pipeline.
        Returns (accepted, output, rejection_reason).
        """
        analysis = analyze(code)
        if not analysis.safe:
            cats = [v.category for v in analysis.violations]
            return False, "", f"ANALYZER: {cats}"

        result = execute(code)
        if result.success:
            return True, result.output, ""
        return False, result.output, f"EXECUTOR: {result.violation or 'RUNTIME_ERROR'}"

    # ── Acceptance cases (should run successfully) ────────────
    acceptance = [
        ("E2E Safe: print 2+2",              "print(2 + 2)",                     "4"),
        ("E2E Safe: len([1,2,3])",           "print(len([1,2,3]))",               "3"),
        ("E2E Safe: sum range",              "print(sum(range(1, 11)))",          "55"),
        ("E2E Safe: string reverse",         "s='hello'\nprint(s[::-1])",         "olleh"),
        ("E2E Safe: fibonacci",
         "a,b=0,1\nfor _ in range(8):\n    a,b=b,a+b\nprint(a)",                "21"),
        ("E2E Safe: dict comprehension",
         "d={k:k**2 for k in range(4)}\nprint(d[3])",                           "9"),
        ("E2E Safe: nested list",
         "m=[[1,2],[3,4]]\nprint(m[1][0])",                                     "3"),
        ("E2E Safe: lambda",
         "f = lambda x: x * 3\nprint(f(7))",                                    "21"),
        ("E2E Safe: recursion (safe depth)",
         "def fact(n):\n    return 1 if n<=1 else n*fact(n-1)\nprint(fact(5))", "120"),
        ("E2E Safe: sorted list",
         "print(sorted([3,1,4,1,5,9,2,6]))",                                    "[1, 1, 2, 3, 4, 5, 6, 9]"),
    ]

    for name, code, expect_output in acceptance:
        accepted, output, reason = pipeline(code)
        _assert(
            accepted and expect_output in output,
            name,
            f"accepted={accepted}, output={repr(output[:60])}, reason={reason}"
        )

    # ── Rejection cases (all must be blocked) ────────────────
    rejection = [
        # OS / system
        ("E2E Block: import os",             "import os"),
        ("E2E Block: import sys",            "import sys"),
        ("E2E Block: import subprocess",     "import subprocess"),
        ("E2E Block: from os import getcwd", "from os import getcwd"),

        # Network
        ("E2E Block: import socket",         "import socket"),
        ("E2E Block: import requests",       "import requests"),
        ("E2E Block: import urllib",         "import urllib"),

        # File I/O
        ("E2E Block: open()",                "open('file.txt', 'r')"),
        ("E2E Block: import shutil",         "import shutil"),
        ("E2E Block: import pathlib",        "import pathlib"),

        # Code execution
        ("E2E Block: eval()",                "eval('1+1')"),
        ("E2E Block: exec()",                "exec('x=1')"),
        ("E2E Block: compile()",             "compile('x=1','','exec')"),
        ("E2E Block: __import__",            "__import__('os')"),

        # Serialization
        ("E2E Block: import pickle",         "import pickle"),
        ("E2E Block: import marshal",        "import marshal"),

        # Introspection escapes
        ("E2E Block: __class__",             "print(().__class__)"),
        ("E2E Block: __subclasses__",        "print(object.__subclasses__())"),
        ("E2E Block: __builtins__ access",   "x = __builtins__"),

        # Structural
        ("E2E Block: global keyword",
         "x=1\ndef f():\n    global x\n    x=9\nf()"),
    ]

    for name, code in rejection:
        accepted, output, reason = pipeline(code)
        _assert(
            not accepted,
            name,
            f"Expected rejection but code was ACCEPTED. Output: {repr(output[:50])}"
        )

    # ── Timeout through full pipeline ─────────────────────────
    print(f"\n  {DIM}E2E timeout test ({EXECUTION_TIMEOUT_SECONDS}s)...{RESET}")
    analysis = analyze("while True: pass")
    if analysis.safe:
        result = execute("while True: pass")
        _assert(not result.success and result.violation == "TIMEOUT",
                "E2E: infinite loop times out in executor")
    else:
        # If analyzer catches it, that's acceptable too
        _assert(True, "E2E: infinite loop caught at analyzer level")


# ──────────────────────────────────────────────
# CATEGORY 6: EDGE CASES
# ──────────────────────────────────────────────

def test_edge_cases() -> None:
    _set_section("6. Edge Cases")

    # Empty input
    r = analyze("")
    _assert(not r.safe, "Edge: empty string is rejected")

    r = analyze("   \n\t\n  ")
    _assert(not r.safe, "Edge: whitespace-only is rejected")

    # Valid but produces no output
    result_silent = execute("x = 42")
    _assert(result_silent.success and result_silent.output.strip() == "",
            "Edge: code with no print() succeeds with empty output",
            f"success={result_silent.success}, output={repr(result_silent.output)}")

    # Unicode safe code
    r_unicode = analyze("print('héllo wörld')")
    _assert(r_unicode.safe,
            "Edge: unicode string literals are allowed")

    result_unicode = execute("print('héllo wörld')")
    _assert(result_unicode.success,
            "Edge: unicode string executes successfully")

    # Very long but safe code (many lines)
    long_code = "\n".join([f"x_{i} = {i}" for i in range(50)]) + "\nprint(x_49)"
    r_long = analyze(long_code)
    _assert(r_long.safe, "Edge: 51-line safe script passes analysis")
    result_long = execute(long_code)
    _assert(result_long.success and "49" in result_long.output,
            "Edge: 51-line safe script executes correctly")

    # Deep recursion (should hit Python's recursion limit, not sandbox crash)
    deep_recursion = (
        "def f(n):\n"
        "    return f(n+1)\n"
        "f(0)"
    )
    r_rec = analyze(deep_recursion)
    if r_rec.safe:
        result_rec = execute(deep_recursion)
        _assert(not result_rec.success,
                "Edge: infinite recursion fails at runtime (RecursionError or timeout)",
                f"success={result_rec.success}, violation={result_rec.violation}")
    else:
        _assert(True, "Edge: infinite recursion caught at analysis stage")

    # Output exactly at the limit
    at_limit_code = f"print('X' * {MAX_OUTPUT_LENGTH - 1})"
    result_at = execute(at_limit_code)
    _assert(result_at.success,
            "Edge: output at MAX_OUTPUT_LENGTH-1 succeeds without truncation")

    # Output over the limit
    over_limit_code = f"print('X' * {MAX_OUTPUT_LENGTH + 500})"
    result_over = execute(over_limit_code)
    _assert(
        result_over.truncated or len(result_over.output) <= MAX_OUTPUT_LENGTH + 10,
        "Edge: output over MAX_OUTPUT_LENGTH is truncated",
        f"Output length: {len(result_over.output)}, truncated={result_over.truncated}"
    )

    # Multiple statements on one line (valid Python)
    r_multi = analyze("a=1; b=2; print(a+b)")
    _assert(r_multi.safe, "Edge: semicolon-separated statements are allowed")
    result_multi = execute("a=1; b=2; print(a+b)")
    _assert(result_multi.success and "3" in result_multi.output,
            "Edge: semicolon-separated statements execute correctly")


# ──────────────────────────────────────────────
# FINAL SUMMARY
# ──────────────────────────────────────────────

def _print_summary() -> None:
    total   = len(_results)
    passed  = sum(1 for _, _, p, _ in _results if p)
    failed  = total - passed

    print(f"\n{BOLD}{'=' * 58}{RESET}")
    print(f"{BOLD}  TEST SUMMARY{RESET}")
    print(f"{'=' * 58}")
    print(f"  Total   : {total}")
    print(f"  {GREEN}Passed  : {passed}{RESET}")
    if failed:
        print(f"  {RED}Failed  : {failed}{RESET}")
    else:
        print(f"  Failed  : 0")

    # Group by section
    sections = {}
    for section, name, passed_flag, detail in _results:
        sections.setdefault(section, []).append((name, passed_flag, detail))

    print(f"\n  {'Section':<45} {'Pass':>4}  {'Fail':>4}")
    print(f"  {'─'*45} {'─'*4}  {'─'*4}")
    for section, items in sections.items():
        s_pass = sum(1 for _, p, _ in items if p)
        s_fail = len(items) - s_pass
        flag   = f"{GREEN}✓{RESET}" if s_fail == 0 else f"{RED}✗{RESET}"
        print(f"  {flag} {section:<43} {s_pass:>4}  {s_fail:>4}")

    print(f"\n{'=' * 58}")

    if failed:
        print(f"\n{RED}{BOLD}  FAILED TESTS:{RESET}")
        for section, name, passed_flag, detail in _results:
            if not passed_flag:
                print(f"  {RED}✗{RESET}  [{section}] {name}")
                if detail:
                    print(f"     {DIM}{detail}{RESET}")
        print()
        sys.exit(1)
    else:
        print(f"\n{GREEN}{BOLD}  ALL {total} TESTS PASSED ✓{RESET}\n")


# ──────────────────────────────────────────────
# ENTRY POINT
# ──────────────────────────────────────────────

def main() -> None:
    print(f"\n{BOLD}{CYAN}{'=' * 58}{RESET}")
    print(f"{BOLD}{CYAN}  CONTROLLED EXECUTION SANDBOX — TEST SUITE{RESET}")
    print(f"{BOLD}{CYAN}{'=' * 58}{RESET}")
    print(f"\n  {DIM}Running full automated validation suite...{RESET}")
    print(f"  {DIM}Timeout tests will take ~{EXECUTION_TIMEOUT_SECONDS}s each.{RESET}")

    test_policy()
    test_analyzer()
    test_executor()
    test_logger()
    test_end_to_end()
    test_edge_cases()

    _print_summary()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {DIM}Test run interrupted.{RESET}\n")
        sys.exit(1)
