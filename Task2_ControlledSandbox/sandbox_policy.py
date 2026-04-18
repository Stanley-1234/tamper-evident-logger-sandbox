"""
===============================================================
 Controlled Execution Sandbox
 Module 1: Security Policy — Blocklist, Allowlist, Severity
===============================================================
 Author  : Stanley Ikediasor Uchechukwu
 Project : Cybersecurity Internship Assessment
 Module  : sandbox_policy.py
---------------------------------------------------------------
 This module is the single source of truth for all security
 policy decisions in the sandbox. Every rule about what is
 permitted or forbidden lives here.

 No execution logic belongs in this file — it is purely
 declarative. This separation means policy can be updated
 without touching the analyzer or executor.
===============================================================
"""

# ──────────────────────────────────────────────
# SECTION 1: TIMEOUT & RESOURCE LIMITS
# ──────────────────────────────────────────────

# Maximum wall-clock seconds a submitted script is allowed to run.
# After this, execution is terminated and a timeout violation is logged.
# 5 seconds is generous for safe computation; tight enough to stop
# infinite loops before they cause noticeable resource exhaustion.
EXECUTION_TIMEOUT_SECONDS = 5

# Maximum number of output characters captured from a script.
# Prevents memory exhaustion via print("A" * 10**9).
MAX_OUTPUT_LENGTH = 4096   # 4 KB


# ──────────────────────────────────────────────
# SECTION 2: BLOCKED MODULES
# ──────────────────────────────────────────────
# Any import of these module names is a HIGH-severity violation.
# The list covers: OS interaction, network, file I/O, process
# spawning, serialization abuse, and introspection escape routes.

BLOCKED_MODULES = {
    # Operating system & process control
    "os", "sys", "signal", "ctypes", "resource",
    "platform", "sysconfig", "posix", "nt", "winreg",

    # Subprocess / shell execution
    "subprocess", "multiprocessing", "threading",
    "concurrent", "asyncio",

    # Network
    "socket", "ssl", "http", "urllib", "urllib2",
    "urllib3", "requests", "ftplib", "smtplib",
    "imaplib", "poplib", "telnetlib", "xmlrpc",
    "socketserver", "email",

    # File system
    "shutil", "pathlib", "glob", "fnmatch",
    "tempfile", "fileinput", "io",

    # Serialization / deserialization (code execution vectors)
    "pickle", "shelve", "marshal", "importlib",
    "pkgutil", "zipimport", "zipfile", "tarfile",

    # Introspection and dynamic execution
    "inspect", "dis", "ast", "gc", "weakref",
    "traceback", "linecache", "tokenize",
    "compileall", "py_compile",

    # Cryptography / hashing (not needed in sandbox)
    "hashlib", "hmac", "secrets",

    # C extension / FFI
    "cffi", "cython",
}


# ──────────────────────────────────────────────
# SECTION 3: BLOCKED BUILTINS
# ──────────────────────────────────────────────
# These Python built-in names are forbidden regardless of how
# they are used. They are the most common escape vectors from
# a restricted exec() environment.

BLOCKED_BUILTINS = {
    # Dynamic code execution — the primary escape route
    "eval", "exec", "compile",

    # Import machinery — used to load blocked modules at runtime
    "__import__", "importlib",

    # Introspection — used to traverse the class hierarchy
    # and recover dangerous references (e.g., os via __class__.__mro__)
    "vars", "dir", "globals", "locals", "getattr", "setattr",
    "delattr", "hasattr",

    # Object / type manipulation
    "type", "object", "super", "classmethod", "staticmethod",
    "property",

    # File I/O
    "open", "input",

    # Memory / low-level
    "memoryview", "bytearray", "bytes",

    # Process exit
    "exit", "quit",

    # Iteration escape
    "__loader__", "__spec__", "__builtins__",
}


# ──────────────────────────────────────────────
# SECTION 4: BLOCKED KEYWORDS / PATTERNS
# ──────────────────────────────────────────────
# String-level patterns checked BEFORE AST parsing.
# These catch obfuscated payloads that try to bypass AST analysis
# (e.g., constructing module names as string fragments).

BLOCKED_PATTERNS = [
    # Import statements in any form
    "import ",
    "__import__",

    # Dangerous builtins spelled out
    "eval(", "exec(", "compile(",

    # File access
    "open(",

    # Dunder attribute access — MRO escape technique
    "__class__", "__bases__", "__subclasses__",
    "__mro__", "__globals__", "__builtins__",
    "__dict__", "__code__", "__func__",

    # OS access via attribute chains
    "os.system", "os.popen", "os.exec",
    "os.spawn", "os.remove", "os.path",

    # Shell injection
    "system(", "popen(",

    # Dynamic attribute lookup
    "getattr(", "setattr(", "delattr(",

    # Codec-based obfuscation
    "decode(", "encode(",
    "rot_13", "base64",

    # String concatenation used to build blocked names
    # (e.g. '__im' + 'port__') — flag raw dunder fragments
    "__im", "__bu", "__cl",
]


# ──────────────────────────────────────────────
# SECTION 5: ALLOWED BUILTINS
# ──────────────────────────────────────────────
# ONLY these names are injected into the exec() globals dict.
# Every other builtin is stripped out. This is the allowlist —
# the sandbox operates on a deny-by-default principle.

ALLOWED_BUILTINS = {
    # Output
    "print": print,

    # Type constructors (safe — no I/O or import capability)
    "int": int, "float": float, "str": str,
    "bool": bool, "list": list, "dict": dict,
    "tuple": tuple, "set": set, "frozenset": frozenset,
    "complex": complex,

    # Sequence operations
    "len": len, "range": range, "enumerate": enumerate,
    "zip": zip, "map": map, "filter": filter,
    "reversed": reversed, "sorted": sorted,

    # Math builtins
    "abs": abs, "round": round, "sum": sum,
    "min": min, "max": max, "pow": pow,
    "divmod": divmod,

    # Iteration
    "iter": iter, "next": next,

    # Inspection (safe subset)
    "isinstance": isinstance, "issubclass": issubclass,
    "callable": callable,

    # String / repr
    "repr": repr, "format": format, "chr": chr, "ord": ord,
    "bin": bin, "oct": oct, "hex": hex,

    # Boolean logic
    "all": all, "any": any,

    # Exception types — needed for try/except in user code
    "Exception": Exception,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "IndexError": IndexError,
    "KeyError": KeyError,
    "ZeroDivisionError": ZeroDivisionError,
    "StopIteration": StopIteration,
    "RuntimeError": RuntimeError,

    # None/True/False constants (normally implicit but explicit is safer)
    "None": None,
    "True": True,
    "False": False,
}


# ──────────────────────────────────────────────
# SECTION 6: ALLOWED AST NODE TYPES
# ──────────────────────────────────────────────
# AST node types that are SAFE to appear in submitted code.
# Any node type NOT in this set triggers a HIGH violation.
# This is the most precise layer — it rejects code constructs
# that cannot be expressed in blocked keywords but are still
# dangerous (e.g., subscript-based dunder traversal).

import ast as _ast   # imported here to keep policy self-contained

ALLOWED_AST_NODES = {
    # Module / expression wrapper
    _ast.Module, _ast.Expr, _ast.Interactive,

    # Literals
    _ast.Constant, _ast.JoinedStr, _ast.FormattedValue,

    # Data structures
    _ast.List, _ast.Tuple, _ast.Set, _ast.Dict,
    _ast.ListComp, _ast.SetComp, _ast.DictComp,
    _ast.GeneratorExp,

    # Names and attribute access (controlled at execution time)
    _ast.Name, _ast.Load, _ast.Store, _ast.Del,
    _ast.Attribute,

    # Operators
    _ast.BinOp, _ast.UnaryOp, _ast.BoolOp, _ast.Compare,
    _ast.Add, _ast.Sub, _ast.Mult, _ast.Div, _ast.FloorDiv,
    _ast.Mod, _ast.Pow, _ast.LShift, _ast.RShift,
    _ast.BitOr, _ast.BitXor, _ast.BitAnd, _ast.MatMult,
    _ast.And, _ast.Or, _ast.Not, _ast.Invert, _ast.UAdd, _ast.USub,
    _ast.Eq, _ast.NotEq, _ast.Lt, _ast.LtE, _ast.Gt, _ast.GtE,
    _ast.Is, _ast.IsNot, _ast.In, _ast.NotIn,

    # Control flow
    _ast.If, _ast.For, _ast.While, _ast.Break, _ast.Continue,
    _ast.Pass,

    # Functions (definitions and calls — imports are blocked separately)
    _ast.FunctionDef, _ast.AsyncFunctionDef,
    _ast.Return, _ast.Yield, _ast.YieldFrom,
    _ast.Call, _ast.arguments, _ast.arg,
    _ast.keyword, _ast.Starred,

    # Assignment
    _ast.Assign, _ast.AugAssign, _ast.AnnAssign,
    _ast.NamedExpr,

    # Exception handling
    _ast.Try, _ast.ExceptHandler, _ast.Raise,
    _ast.Assert,

    # Deletion
    _ast.Delete,

    # Slicing
    _ast.Subscript, _ast.Slice, _ast.Index
    if hasattr(_ast, "Index") else type(None),

    # Comprehension internals
    _ast.comprehension,

    # With statement (no file I/O — blocked at execution level)
    _ast.With, _ast.withitem,

    # Ternary / conditional expression (e.g. x if cond else y)
    _ast.IfExp,

    # Lambda
    _ast.Lambda,

    # f-string internals
    _ast.JoinedStr, _ast.FormattedValue,

    # Type comment / annotation
    _ast.Expression,

    # Walrus operator
    _ast.NamedExpr if hasattr(_ast, "NamedExpr") else type(None),

    # Python 3.10+ match statement (allowed structurally, safe)
    _ast.Match if hasattr(_ast, "Match") else type(None),
    _ast.match_case if hasattr(_ast, "match_case") else type(None),
}

# Remove any None placeholders added for missing node types
ALLOWED_AST_NODES.discard(type(None))


# ──────────────────────────────────────────────
# SECTION 7: SEVERITY CLASSIFICATION
# ──────────────────────────────────────────────
# Every violation is assigned a severity level:
#   LOW    — mildly suspicious; may be a false positive
#   MEDIUM — clearly policy-violating but not immediately dangerous
#   HIGH   — confirmed dangerous; execution must be blocked

SEVERITY_LOW    = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH   = "HIGH"

# Maps violation categories to severity levels
VIOLATION_SEVERITY = {
    "BLOCKED_PATTERN"  : SEVERITY_HIGH,
    "BLOCKED_IMPORT"   : SEVERITY_HIGH,
    "BLOCKED_BUILTIN"  : SEVERITY_HIGH,
    "BLOCKED_AST_NODE" : SEVERITY_HIGH,
    "SYNTAX_ERROR"     : SEVERITY_MEDIUM,
    "TIMEOUT"          : SEVERITY_MEDIUM,
    "RUNTIME_ERROR"    : SEVERITY_LOW,
    "OUTPUT_TRUNCATED" : SEVERITY_LOW,
}

# Human-readable descriptions for each violation category
VIOLATION_DESCRIPTIONS = {
    "BLOCKED_PATTERN"  : "Forbidden pattern or keyword detected in source code",
    "BLOCKED_IMPORT"   : "Attempt to import a restricted module",
    "BLOCKED_BUILTIN"  : "Use of a forbidden built-in function or name",
    "BLOCKED_AST_NODE" : "Code structure contains a prohibited operation",
    "SYNTAX_ERROR"     : "Submitted code has a syntax error",
    "TIMEOUT"          : f"Execution exceeded {EXECUTION_TIMEOUT_SECONDS}s time limit",
    "RUNTIME_ERROR"    : "Runtime exception occurred during execution",
    "OUTPUT_TRUNCATED" : f"Output exceeded {MAX_OUTPUT_LENGTH} character limit",
}
