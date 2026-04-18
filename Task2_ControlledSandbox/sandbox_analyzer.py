"""
===============================================================
 Controlled Execution Sandbox
 Module 2: Static Analyzer — Keyword Scan + AST Inspection
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_analyzer.py
---------------------------------------------------------------
 This module implements Layer 1 of the two-layer security
 pipeline: static analysis.

 Static analysis happens BEFORE any code runs. It examines
 the code as text and as a parsed syntax tree (AST), rejecting
 anything that matches the security policy defined in
 sandbox_policy.py.

 Two analysis passes are performed:
   Pass 1 — Pattern scan: fast string-level check for
            blocked keywords and dangerous patterns
   Pass 2 — AST inspection: structural analysis of what
            the code actually does (not just what it says)

 Only code that passes BOTH passes is forwarded to the
 execution engine (sandbox_executor.py).
===============================================================
"""

import ast
from dataclasses import dataclass, field
from typing import List

from sandbox_policy import (
    BLOCKED_PATTERNS,
    BLOCKED_MODULES,
    BLOCKED_BUILTINS,
    ALLOWED_AST_NODES,
    VIOLATION_SEVERITY,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
)


# ──────────────────────────────────────────────
# SECTION 1: RESULT DATA STRUCTURES
# ──────────────────────────────────────────────

@dataclass
class Violation:
    """
    Represents a single policy violation found during analysis.

    Attributes:
        category  : The class of violation (e.g. 'BLOCKED_IMPORT').
        severity  : 'LOW', 'MEDIUM', or 'HIGH'.
        detail    : Human-readable explanation of what was found.
        line      : Source line number where the violation was found,
                    or None if not applicable (e.g., pattern scan).
    """
    category : str
    severity : str
    detail   : str
    line     : int | None = None

    def __str__(self) -> str:
        loc = f" (line {self.line})" if self.line else ""
        return f"[{self.severity}] {self.category}{loc}: {self.detail}"


@dataclass
class AnalysisResult:
    """
    The complete result of analyzing a code submission.

    Attributes:
        safe       : True only when zero violations were found.
        violations : Ordered list of all violations detected.
        summary    : One-line human-readable verdict.
    """
    safe       : bool
    violations : List[Violation] = field(default_factory=list)
    summary    : str = ""

    def highest_severity(self) -> str | None:
        """Returns the highest severity level found, or None if safe."""
        if not self.violations:
            return None
        order = {SEVERITY_HIGH: 3, SEVERITY_MEDIUM: 2, "LOW": 1}
        return max(self.violations, key=lambda v: order.get(v.severity, 0)).severity


# ──────────────────────────────────────────────
# SECTION 2: PASS 1 — PATTERN SCAN
# ──────────────────────────────────────────────

def _pattern_scan(code: str) -> List[Violation]:
    """
    Performs a fast string-level scan for blocked patterns.

    This is intentionally run BEFORE AST parsing because:
      1. It catches obfuscated payloads that might still be
         valid Python syntax (e.g. dunder fragment strings)
      2. It provides an early exit — no need to parse if obvious
         dangerous content is already present

    The scan is case-sensitive for most patterns (Python keywords
    are case-sensitive), but normalizes whitespace.

    Args:
        code (str): Raw source code submitted by the user.

    Returns:
        List[Violation]: All pattern-level violations found.
    """
    violations = []

    # Normalize: collapse multiple spaces but preserve newlines
    # This prevents trivial bypasses like "import   os"
    normalized = " ".join(code.split())

    for pattern in BLOCKED_PATTERNS:
        if pattern in normalized or pattern in code:
            violations.append(Violation(
                category = "BLOCKED_PATTERN",
                severity = VIOLATION_SEVERITY["BLOCKED_PATTERN"],
                detail   = f"Forbidden pattern detected: '{pattern}'",
                line     = None,
            ))
            # Report first match per pattern — continue scanning
            # so all violations are surfaced, not just the first

    return violations


# ──────────────────────────────────────────────
# SECTION 3: PASS 2 — AST INSPECTION
# ──────────────────────────────────────────────

class _PolicyVisitor(ast.NodeVisitor):
    """
    AST node visitor that walks the entire syntax tree and
    flags any node or name that violates the sandbox policy.

    Why AST instead of just string matching?
    String matching can miss:
      - Aliased imports:  `import os as operating_system`
      - From-imports:     `from os import system`
      - Attribute access: `__builtins__['eval']`

    The AST sees through all of these because it represents
    the actual structure of the code, not just its text.
    """

    def __init__(self):
        self.violations: List[Violation] = []

    # ── Import checks ────────────────────────────────────────

    def visit_Import(self, node: ast.Import) -> None:
        """Catches: import os, import socket as s, etc."""
        for alias in node.names:
            module_name = alias.name.split(".")[0]   # top-level module
            if module_name in BLOCKED_MODULES:
                self.violations.append(Violation(
                    category = "BLOCKED_IMPORT",
                    severity = VIOLATION_SEVERITY["BLOCKED_IMPORT"],
                    detail   = f"Import of restricted module: '{alias.name}'",
                    line     = node.lineno,
                ))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Catches: from os import system, from socket import *, etc."""
        module_name = (node.module or "").split(".")[0]
        if module_name in BLOCKED_MODULES:
            imported = [a.name for a in node.names]
            self.violations.append(Violation(
                category = "BLOCKED_IMPORT",
                severity = VIOLATION_SEVERITY["BLOCKED_IMPORT"],
                detail   = (
                    f"Import from restricted module '{node.module}': "
                    f"{imported}"
                ),
                line     = node.lineno,
            ))
        self.generic_visit(node)

    # ── Call checks ──────────────────────────────────────────

    def visit_Call(self, node: ast.Call) -> None:
        """
        Catches direct calls to blocked builtins:
          eval(...), exec(...), open(...), __import__(...)
        Also catches attribute calls: os.system(...) — though
        os itself would be blocked at the import level first.
        """
        func = node.func

        # Direct name call: eval(), exec(), open()
        if isinstance(func, ast.Name):
            if func.id in BLOCKED_BUILTINS:
                self.violations.append(Violation(
                    category = "BLOCKED_BUILTIN",
                    severity = VIOLATION_SEVERITY["BLOCKED_BUILTIN"],
                    detail   = f"Call to forbidden built-in: '{func.id}()'",
                    line     = node.lineno,
                ))

        # Attribute call: something.system(), something.popen()
        elif isinstance(func, ast.Attribute):
            if func.attr in {"system", "popen", "exec", "spawn",
                             "remove", "unlink", "rmdir", "open"}:
                self.violations.append(Violation(
                    category = "BLOCKED_BUILTIN",
                    severity = VIOLATION_SEVERITY["BLOCKED_BUILTIN"],
                    detail   = (
                        f"Call to restricted method: "
                        f"'.{func.attr}()' — possible OS interaction"
                    ),
                    line     = node.lineno,
                ))

        self.generic_visit(node)

    # ── Dunder attribute access check ────────────────────────

    def visit_Attribute(self, node: ast.Attribute) -> None:
        """
        Catches attribute access to dunder names used in
        class hierarchy traversal attacks:
          x.__class__.__bases__[0].__subclasses__()
        This technique can recover references to 'os' and other
        modules without using 'import' at all.
        """
        dangerous_attrs = {
            "__class__", "__bases__", "__subclasses__", "__mro__",
            "__globals__", "__builtins__", "__dict__", "__code__",
            "__func__", "__wrapped__", "__closure__",
        }
        if node.attr in dangerous_attrs:
            self.violations.append(Violation(
                category = "BLOCKED_PATTERN",
                severity = VIOLATION_SEVERITY["BLOCKED_PATTERN"],
                detail   = (
                    f"Access to restricted dunder attribute: "
                    f"'.{node.attr}' — possible class hierarchy escape"
                ),
                line     = node.lineno,
            ))
        self.generic_visit(node)

    # ── Node type whitelist check ─────────────────────────────

    def visit_Global(self, node: ast.Global) -> None:
        """Block 'global' declarations — they can expose outer scope."""
        self.violations.append(Violation(
            category = "BLOCKED_AST_NODE",
            severity = VIOLATION_SEVERITY["BLOCKED_AST_NODE"],
            detail   = (
                f"'global' statement is not permitted: "
                f"variables {node.names}"
            ),
            line     = node.lineno,
        ))

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        """Block 'nonlocal' — can manipulate enclosing scope state."""
        self.violations.append(Violation(
            category = "BLOCKED_AST_NODE",
            severity = VIOLATION_SEVERITY["BLOCKED_AST_NODE"],
            detail   = (
                f"'nonlocal' statement is not permitted: "
                f"variables {node.names}"
            ),
            line     = node.lineno,
        ))

    def generic_visit(self, node: ast.AST) -> None:
        """
        Called for every node type not handled by a specific visitor.
        Checks whether the node type itself is in the allowlist.
        """
        node_type = type(node)
        if node_type not in ALLOWED_AST_NODES:
            # Only flag node types we haven't already explicitly handled
            handled = {
                ast.Import, ast.ImportFrom, ast.Call,
                ast.Attribute, ast.Global, ast.Nonlocal,
            }
            if node_type not in handled:
                self.violations.append(Violation(
                    category = "BLOCKED_AST_NODE",
                    severity = VIOLATION_SEVERITY["BLOCKED_AST_NODE"],
                    detail   = (
                        f"Prohibited AST node type: "
                        f"'{node_type.__name__}' — operation not permitted"
                    ),
                    line     = getattr(node, "lineno", None),
                ))
        # Always recurse into children
        super().generic_visit(node)


def _ast_inspect(code: str) -> List[Violation]:
    """
    Parses the code into an AST and walks it with _PolicyVisitor.

    Args:
        code (str): Source code that has already passed the pattern scan.

    Returns:
        List[Violation]: AST-level violations found.
        Returns a single SYNTAX_ERROR violation if parsing fails.
    """
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as e:
        return [Violation(
            category = "SYNTAX_ERROR",
            severity = VIOLATION_SEVERITY["SYNTAX_ERROR"],
            detail   = f"SyntaxError: {e.msg} (line {e.lineno})",
            line     = e.lineno,
        )]
    except Exception as e:
        return [Violation(
            category = "SYNTAX_ERROR",
            severity = VIOLATION_SEVERITY["SYNTAX_ERROR"],
            detail   = f"Parse error: {e}",
            line     = None,
        )]

    visitor = _PolicyVisitor()
    visitor.visit(tree)
    return visitor.violations


# ──────────────────────────────────────────────
# SECTION 4: PUBLIC ANALYSIS ENTRY POINT
# ──────────────────────────────────────────────

def analyze(code: str) -> AnalysisResult:
    """
    Runs both analysis passes on a code submission and returns
    a complete AnalysisResult.

    Pipeline:
      1. Pattern scan  (fast, string-level)
      2. AST inspect   (structural, thorough)

    If the pattern scan finds HIGH-severity violations, the AST
    pass is still run — we want to report ALL violations at once
    rather than making the user fix one issue at a time.

    Args:
        code (str): Raw source code submitted by the user.

    Returns:
        AnalysisResult: safe=True only if zero violations found.
    """
    if not code or not code.strip():
        return AnalysisResult(
            safe      = False,
            violations = [Violation(
                category = "SYNTAX_ERROR",
                severity = SEVERITY_MEDIUM,
                detail   = "Empty submission — no code provided.",
            )],
            summary   = "Rejected: empty submission.",
        )

    all_violations: List[Violation] = []

    # Pass 1: Pattern scan
    pattern_violations = _pattern_scan(code)
    all_violations.extend(pattern_violations)

    # Pass 2: AST inspection (always run — surface all issues)
    ast_violations = _ast_inspect(code)
    all_violations.extend(ast_violations)

    safe = len(all_violations) == 0

    if safe:
        summary = "Analysis passed. Code cleared for execution."
    else:
        high_count = sum(1 for v in all_violations if v.severity == SEVERITY_HIGH)
        summary = (
            f"Rejected: {len(all_violations)} violation(s) found "
            f"({high_count} HIGH severity). Execution blocked."
        )

    return AnalysisResult(
        safe       = safe,
        violations = all_violations,
        summary    = summary,
    )


# ──────────────────────────────────────────────
# SECTION 5: SELF-TEST
# ──────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  sandbox_analyzer.py — Self-Test")
    print("=" * 60)

    tests = [
        # (description, code, expect_safe)
        ("Safe: arithmetic",          "x = 2 + 2\nprint(x)",               True),
        ("Safe: list comprehension",  "print([i*2 for i in range(5)])",     True),
        ("Safe: function def",        "def add(a,b):\n    return a+b\nprint(add(3,4))", True),
        ("Block: import os",          "import os",                          False),
        ("Block: from os import",     "from os import system",              False),
        ("Block: eval()",             "eval('1+1')",                        False),
        ("Block: exec()",             "exec('print(1)')",                   False),
        ("Block: open()",             "open('file.txt','r')",               False),
        ("Block: __import__",         "__import__('os')",                   False),
        ("Block: dunder class",       "x = ().__class__",                   False),
        ("Block: import subprocess",  "import subprocess",                  False),
        ("Block: socket",             "import socket",                      False),
        ("Block: global statement",   "x=1\ndef f():\n    global x",       False),
        ("Block: syntax error",       "def f(:\n    pass",                  False),
        ("Block: empty code",         "",                                   False),
    ]

    passed = 0
    for desc, code, expect_safe in tests:
        result = analyze(code)
        status = "✓" if result.safe == expect_safe else "✗ FAIL"
        if result.safe == expect_safe:
            passed += 1
        print(f"  {status}  {desc}")
        if result.safe != expect_safe:
            print(f"       Expected safe={expect_safe}, got safe={result.safe}")
            for v in result.violations:
                print(f"       → {v}")

    print(f"\n  {passed}/{len(tests)} tests passed.\n")
