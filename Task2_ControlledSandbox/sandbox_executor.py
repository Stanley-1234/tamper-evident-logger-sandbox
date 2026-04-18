"""
===============================================================
 Controlled Execution Sandbox
 Module 3: Execution Engine — Restricted exec() + Timeout
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_executor.py
---------------------------------------------------------------
 This module implements Layer 2 of the two-layer security
 pipeline: restricted execution.

 Code only reaches this module if it has ALREADY passed both
 analysis passes in sandbox_analyzer.py. The executor provides
 a second, independent wall of defense — defense in depth.

 Execution is performed using Python's built-in exec() with:
   - A custom __builtins__ dict (allowlist only — no __import__)
   - A fresh, isolated globals namespace per execution
   - stdout capture via io.StringIO
   - A hard wall-clock timeout via concurrent.futures
   - Output length enforcement post-execution

 This is a POLICY-BASED sandbox (not OS-level isolation).
 It is appropriate for a controlled internship/demo environment.
 For production, this layer would be replaced with Docker +
 seccomp filters + Linux namespaces.
===============================================================
"""

import io
import sys
import traceback
from dataclasses import dataclass
from typing import Any

from sandbox_policy import (
    ALLOWED_BUILTINS,
    EXECUTION_TIMEOUT_SECONDS,
    MAX_OUTPUT_LENGTH,
    VIOLATION_SEVERITY,
)


# ──────────────────────────────────────────────
# SECTION 1: RESULT DATA STRUCTURE
# ──────────────────────────────────────────────

@dataclass
class ExecutionResult:
    """
    The complete result of a sandboxed code execution attempt.

    Attributes:
        success      : True if code ran to completion without error.
        output       : Captured stdout from the execution.
        error        : Error message if execution failed or was blocked.
        violation    : Violation category if a runtime policy was broken.
                       e.g. 'TIMEOUT', 'RUNTIME_ERROR', 'OUTPUT_TRUNCATED'
        elapsed_ms   : Approximate wall-clock execution time in milliseconds.
        truncated    : True if output was cut off at MAX_OUTPUT_LENGTH.
    """
    success    : bool
    output     : str  = ""
    error      : str  = ""
    violation  : str  = ""
    elapsed_ms : float = 0.0
    truncated  : bool  = False


# ──────────────────────────────────────────────
# SECTION 2: EXECUTION WORKER
# ──────────────────────────────────────────────

def _execution_worker(code: str) -> dict:
    """
    The actual code execution — runs inside a thread with a timeout.

    This function is called by execute() inside a
    ThreadPoolExecutor so it can be interrupted by a timeout.

    It uses exec() with a carefully constructed globals dict that:
      - Sets __builtins__ to ONLY the allowed built-in functions
      - Provides a clean, empty locals namespace
      - Has no access to the surrounding Python environment

    Stdout is redirected to an in-memory StringIO buffer so we
    can capture print() output without it reaching the terminal,
    and so we can enforce the MAX_OUTPUT_LENGTH limit.

    Args:
        code (str): Source code that has already passed analysis.

    Returns:
        dict: Raw result dict (converted to ExecutionResult by caller).
    """
    # Capture stdout
    captured_output = io.StringIO()
    original_stdout = sys.stdout

    try:
        sys.stdout = captured_output

        # Build the restricted execution namespace.
        # CRITICAL: __builtins__ must be a dict (not the builtins module).
        # Passing the module gives full access to __import__ and everything.
        # Passing a custom dict gives ONLY what we explicitly allow.
        restricted_globals = {
            "__builtins__" : ALLOWED_BUILTINS,
            "__name__"     : "__sandbox__",
            "__doc__"      : None,
        }

        # Execute in the restricted namespace.
        # The second argument (locals) is a fresh empty dict,
        # ensuring no bleed between executions.
        exec(code, restricted_globals, {})   # noqa: S102

        output = captured_output.getvalue()
        return {"success": True, "output": output, "error": ""}

    except NameError as e:
        # NameError is the most common runtime violation in the sandbox.
        # It fires when user code references a name that is not in
        # ALLOWED_BUILTINS and not defined in their own code.
        # e.g. "import" was blocked, so referencing 'os' raises NameError.
        output = captured_output.getvalue()
        return {
            "success"  : False,
            "output"   : output,
            "error"    : (
                f"NameError: '{e}'\n"
                f"Hint: This name is not available in the sandbox. "
                f"Only safe built-ins are permitted."
            ),
            "violation": "RUNTIME_ERROR",
        }

    except RecursionError:
        output = captured_output.getvalue()
        return {
            "success"  : False,
            "output"   : output,
            "error"    : (
                "RecursionError: Maximum recursion depth exceeded. "
                "Deeply nested recursion is not permitted in the sandbox."
            ),
            "violation": "RUNTIME_ERROR",
        }

    except MemoryError:
        output = captured_output.getvalue()
        return {
            "success"  : False,
            "output"   : output,
            "error"    : (
                "MemoryError: Execution consumed too much memory. "
                "Large data structure allocation is not permitted."
            ),
            "violation": "RUNTIME_ERROR",
        }

    except Exception as e:
        # Catch all other runtime exceptions (ZeroDivisionError,
        # TypeError, etc.) — these are legitimate errors in user code,
        # not necessarily security violations.
        output = captured_output.getvalue()
        error_type = type(e).__name__
        return {
            "success"  : False,
            "output"   : output,
            "error"    : f"{error_type}: {e}",
            "violation": "RUNTIME_ERROR",
        }

    finally:
        # ALWAYS restore stdout — even if an exception was raised.
        # Failing to restore stdout would break the entire CLI after
        # the first error.
        sys.stdout = original_stdout


# ──────────────────────────────────────────────
# SECTION 3: PUBLIC EXECUTION ENTRY POINT
# ──────────────────────────────────────────────

def execute(code: str) -> ExecutionResult:
    """
    Executes a pre-analyzed code string in the restricted sandbox.

    Uses a subprocess-based runner for true process isolation:
      - The code runs in a completely separate OS process
      - If execution exceeds EXECUTION_TIMEOUT_SECONDS, the
        process is forcibly killed via process.kill()
      - This prevents infinite loops from blocking the main process

    The subprocess runs sandbox_executor_worker.py, which applies
    the same ALLOWED_BUILTINS restrictions and stdout capture.

    Args:
        code (str): Source code that has already passed
                    sandbox_analyzer.analyze().

    Returns:
        ExecutionResult: Full result including output, error,
                         violation type, and timing.
    """
    import time
    import subprocess
    import json
    import os
    import sys

    start    = time.perf_counter()
    # Pass code via stdin to avoid shell injection via command args
    worker   = os.path.join(os.path.dirname(__file__), "sandbox_executor_worker.py")

    try:
        proc = subprocess.Popen(
            [sys.executable, worker],
            stdin  = subprocess.PIPE,
            stdout = subprocess.PIPE,
            stderr = subprocess.PIPE,
        )

        try:
            stdout_data, stderr_data = proc.communicate(
                input   = code.encode("utf-8"),
                timeout = EXECUTION_TIMEOUT_SECONDS,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000

            # Worker outputs a JSON result line on stdout
            try:
                raw = json.loads(stdout_data.decode("utf-8").strip())
            except (json.JSONDecodeError, UnicodeDecodeError):
                raw = {
                    "success"  : False,
                    "output"   : "",
                    "error"    : f"Worker communication error: {stderr_data.decode('utf-8', errors='replace')[:200]}",
                    "violation": "RUNTIME_ERROR",
                }

            output    = raw.get("output", "")
            truncated = False

            if len(output) > MAX_OUTPUT_LENGTH:
                output    = output[:MAX_OUTPUT_LENGTH]
                truncated = True
                raw["violation"] = "OUTPUT_TRUNCATED"

            return ExecutionResult(
                success    = raw.get("success", False),
                output     = output,
                error      = raw.get("error", ""),
                violation  = raw.get("violation", ""),
                elapsed_ms = elapsed_ms,
                truncated  = truncated,
            )

        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()   # drain pipes after kill
            elapsed_ms = (time.perf_counter() - start) * 1000
            return ExecutionResult(
                success    = False,
                output     = "",
                error      = (
                    f"Execution timed out after {EXECUTION_TIMEOUT_SECONDS} "
                    f"second(s). Infinite loop or excessive computation detected. "
                    f"Process was forcibly terminated."
                ),
                violation  = "TIMEOUT",
                elapsed_ms = elapsed_ms,
            )

    except Exception as e:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return ExecutionResult(
            success    = False,
            output     = "",
            error      = f"Sandbox infrastructure error: {e}",
            violation  = "RUNTIME_ERROR",
            elapsed_ms = elapsed_ms,
        )


# ──────────────────────────────────────────────
# SECTION 4: SELF-TEST
# ──────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  sandbox_executor.py — Self-Test")
    print("=" * 60)

    tests = [
        # (description, code, expect_success, expected_output_contains)
        ("Safe: print 2+2",          "print(2 + 2)",                      True,  "4"),
        ("Safe: len list",           "print(len([1,2,3]))",                True,  "3"),
        ("Safe: function + call",    "def sq(n): return n*n\nprint(sq(7))", True,  "49"),
        ("Safe: list comprehension", "print([x**2 for x in range(4)])",   True,  "0, 1, 4, 9"),
        ("Safe: multiple prints",    "print('a')\nprint('b')",             True,  "a"),
        ("Runtime: ZeroDivision",    "print(1/0)",                         False, "ZeroDivisionError"),
        ("Runtime: NameError",       "print(undefined_var)",               False, "NameError"),
        ("Timeout: infinite loop",   "while True: pass",                   False, "timed out"),
    ]

    passed = 0
    for desc, code, expect_success, expect_in_output in tests:
        result = execute(code)
        combined = (result.output + result.error).lower()
        output_ok = expect_in_output.lower() in combined
        status_ok = result.success == expect_success
        ok = output_ok and status_ok

        symbol = "✓" if ok else "✗ FAIL"
        if ok:
            passed += 1
        print(f"  {symbol}  {desc}")
        if not ok:
            print(f"       success={result.success} (expected {expect_success})")
            print(f"       output : {repr(result.output[:80])}")
            print(f"       error  : {repr(result.error[:80])}")

    print(f"\n  {passed}/{len(tests)} tests passed.\n")
