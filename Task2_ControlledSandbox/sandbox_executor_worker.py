"""
===============================================================
 Controlled Execution Sandbox
 Subprocess Worker — Restricted exec() Runner
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_executor_worker.py
---------------------------------------------------------------
 This script is launched as a CHILD PROCESS by sandbox_executor.
 It should never be run directly by a user.

 It reads code from stdin, executes it in a restricted
 namespace, and writes a JSON result to stdout.

 Running in a subprocess (not a thread) means:
   - The parent can call proc.kill() to hard-terminate execution
   - An infinite loop or memory bomb kills only this child process
   - The parent CLI and log system remain unaffected
===============================================================
"""

import sys
import io
import json


def main():
    # Read all submitted code from stdin
    code = sys.stdin.read()

    # Build the restricted builtins — must mirror ALLOWED_BUILTINS
    # We reproduce it inline here so this file has no imports from
    # the sandbox package (avoids circular import issues and keeps
    # the worker self-contained and auditable).
    safe_builtins = {
        "print": print,
        "int": int, "float": float, "str": str,
        "bool": bool, "list": list, "dict": dict,
        "tuple": tuple, "set": set, "frozenset": frozenset,
        "complex": complex,
        "len": len, "range": range, "enumerate": enumerate,
        "zip": zip, "map": map, "filter": filter,
        "reversed": reversed, "sorted": sorted,
        "abs": abs, "round": round, "sum": sum,
        "min": min, "max": max, "pow": pow,
        "divmod": divmod,
        "iter": iter, "next": next,
        "isinstance": isinstance, "issubclass": issubclass,
        "callable": callable,
        "repr": repr, "format": format,
        "chr": chr, "ord": ord,
        "bin": bin, "oct": oct, "hex": hex,
        "all": all, "any": any,
        "Exception": Exception,
        "ValueError": ValueError,
        "TypeError": TypeError,
        "IndexError": IndexError,
        "KeyError": KeyError,
        "ZeroDivisionError": ZeroDivisionError,
        "StopIteration": StopIteration,
        "RuntimeError": RuntimeError,
        "None": None,
        "True": True,
        "False": False,
    }

    # Redirect stdout to capture print() output
    captured = io.StringIO()
    sys.stdout = captured

    result = {
        "success"  : False,
        "output"   : "",
        "error"    : "",
        "violation": "",
    }

    try:
        restricted_globals = {
            "__builtins__": safe_builtins,
            "__name__"    : "__sandbox__",
            "__doc__"     : None,
        }
        # Pass restricted_globals as both globals AND locals.
        # This ensures functions defined in user code are placed in the
        # same namespace they look up names from — enabling recursion.
        exec(code, restricted_globals, restricted_globals)   # noqa: S102
        result["success"] = True

    except NameError as e:
        result["error"]     = (
            f"NameError: {e}\n"
            f"Hint: This name is not available in the sandbox."
        )
        result["violation"] = "RUNTIME_ERROR"

    except RecursionError:
        result["error"]     = (
            "RecursionError: Maximum recursion depth exceeded."
        )
        result["violation"] = "RUNTIME_ERROR"

    except MemoryError:
        result["error"]     = (
            "MemoryError: Execution consumed too much memory."
        )
        result["violation"] = "RUNTIME_ERROR"

    except Exception as e:
        result["error"]     = f"{type(e).__name__}: {e}"
        result["violation"] = "RUNTIME_ERROR"

    finally:
        sys.stdout = sys.__stdout__
        result["output"] = captured.getvalue()

    # Write result as a single JSON line to stdout
    # The parent process reads and parses this
    print(json.dumps(result))


if __name__ == "__main__":
    main()
