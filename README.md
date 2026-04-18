# Tamper-Evident Logger & Controlled Execution Sandbox

Two cybersecurity systems built in Python, designed around real-world security engineering principles.

[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-129%20Passed-brightgreen.svg)]()

---

## System 1 — Tamper-Evident Logging System

An audit logging system that uses a SHA-256 hash chain to make log entries cryptographically immutable after creation. Any modification, deletion, or reordering of entries is detected and reported with the exact entry ID and nature of the anomaly.

### How it works

Each log entry stores the SHA-256 hash of the previous entry as `prev_hash`, and its own hash across all fields as `entry_hash`. Breaking any link in the chain — by editing a field, removing an entry, or swapping positions — produces a hash mismatch that the verification engine catches immediately.

### Detection capabilities

| Attack Type | Detection Method | Violation Reported |
|---|---|---|
| Field modification | Hash recomputation mismatch | `HASH_MISMATCH` |
| Entry deletion | Chain break + sequence gap | `CHAIN_BREAK` + `ID_GAP` |
| Entry reordering | Chain break + ID disorder | `CHAIN_BREAK` + `ID_DISORDER` |
| Compound attack | Multiple simultaneous checks | Multiple violations |

### Run it

```bash
cd Task1_TamperEvidentLogger
python logger.py          # engine self-test (all phases)
python tamper_test.py     # attack simulation (4 attacks, all detected)
python main.py            # interactive CLI
```

---

## System 2 — Controlled Execution Sandbox

A policy-based Python code execution environment that enforces a security policy through two independent defence layers before and during runtime.

### Architecture

```
User Input
    │
    ▼
┌─────────────────────────────────────────┐
│  Layer 1: Static Analysis               │
│  • Pattern scan  (33 blocked patterns)  │
│  • AST inspection (node visitor)        │
│  Blocks imports, builtins, dunders      │
└──────────────┬──────────────────────────┘
               │ SAFE only
               ▼
┌─────────────────────────────────────────┐
│  Layer 2: Restricted Execution          │
│  • Subprocess isolation (proc.kill())   │
│  • Custom __builtins__ allowlist only   │
│  • Hard 5s timeout → process killed     │
│  • Output length enforcement            │
└──────────────┬──────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────┐
│  Tamper-Evident Audit Log               │
│  • All events logged to SHA-256 chain   │
│  • Violation log is itself verifiable   │
└─────────────────────────────────────────┘
```

### What it blocks

| Category | Examples |
|---|---|
| OS & system | `os`, `sys`, `signal`, `platform` |
| Subprocess & process | `subprocess`, `multiprocessing`, `threading` |
| Network | `socket`, `requests`, `urllib`, `http` |
| File system | `open()`, `shutil`, `pathlib`, `tempfile` |
| Code injection | `eval()`, `exec()`, `compile()`, `__import__()` |
| Introspection escape | `__class__`, `__subclasses__()`, `__globals__` |
| Infinite loops | Process killed after 5 seconds |
| Serialisation | `pickle`, `marshal`, `shelve` |

### Run it

```bash
cd Task2_ControlledSandbox
python sandbox_test.py    # 129-test automated suite — 0 failures
python sandbox_main.py    # interactive CLI
```

---

## Project Structure

```
├── Task1_TamperEvidentLogger/
│   ├── logger.py              # core engine — hash chain, file I/O, verification
│   ├── main.py                # interactive CLI
│   └── tamper_test.py         # automated attack simulation suite
│
└── Task2_ControlledSandbox/
    ├── sandbox_policy.py          # security rules — single source of truth
    ├── sandbox_analyzer.py        # static analysis — pattern scan + AST inspection
    ├── sandbox_executor.py        # subprocess execution manager
    ├── sandbox_executor_worker.py # isolated child process (killed on timeout)
    ├── sandbox_logger.py          # Task 1 integration — tamper-evident violation log
    ├── sandbox_main.py            # interactive CLI
    └── sandbox_test.py            # 129-test validation suite
```

---

## Tech Stack

- **Python 3.x** — standard library only, no external dependencies
- **`hashlib`** — SHA-256 hash computation
- **`ast`** — Abstract Syntax Tree static analysis
- **`subprocess`** — process isolation and hard timeout enforcement
- **`json` + `pathlib`** — atomic file I/O with cross-platform path handling
- **`concurrent.futures`** — execution management

---

## Key Engineering Decisions

**Subprocess over threads for timeout enforcement**
Python threads cannot be forcibly killed from outside. A child process can be terminated immediately with `proc.kill()`. This is why the sandbox uses `subprocess.Popen` with `proc.communicate(timeout=N)` — the timeout is a hard process kill, not a soft suppression.

**AST analysis over string matching**
String matching catches `import os` but misses aliased imports (`import os as o`) and from-imports (`from os import system`). The AST visitor catches all import forms regardless of aliasing, and detects class hierarchy traversal attacks that have no single blocked string pattern.

**Atomic writes for log integrity**
Log entries are written to a `.tmp` file first, then renamed into place with `os.replace()`. If the process is interrupted mid-write, the original log file is untouched — preventing corruption from power loss or process termination.

**Deny-by-default execution policy**
The sandbox exposes only 51 explicitly permitted builtins. Everything else — including the entire `__builtins__` module — is absent from the execution namespace. Unknown constructs are blocked by default.

**Cross-task integration**
The sandbox violation log is maintained by the Task 1 hash chain engine. If an attacker compromised the system and tried to erase their violation records, `verify_log()` would detect the modification. Detection and audit are coupled at the architecture level.

---

## Sample Output

**Task 1 — Tamper detection:**
```
✗  STATUS: TAMPERED
   Entries scanned : 5
   Issues found    : 3

   Issue #1  Entry ID: 4 — CHAIN_BREAK
   Issue #2  Entry ID: 4 — ID_GAP (expected 3, found 4)
   Issue #3  Entry ID: 5 — ID_GAP (expected 4, found 5)
```

**Task 2 — Attack blocked:**
```
✗  BLOCKED by static analysis
   Severity : HIGH

   [HIGH] BLOCKED_PATTERN: Forbidden pattern detected: 'import '
   [HIGH] BLOCKED_IMPORT (line 1): Import of restricted module: 'os'
```

**Task 2 — Timeout enforcement:**
```
✓  Static analysis passed
✗  Execution TIMEOUT
   Execution timed out after 5 second(s).
   Process was forcibly terminated.
```

---

## Author

**Stanley Ikediasor Uchechukwu**
Cybersecurity | Ethical Hacking & Penetration Testing | SIU Security Lab

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue.svg)](https://linkedin.com/in/stanleyikediasor)
[![GitHub](https://img.shields.io/badge/GitHub-Follow-black.svg)](https://github.com/Stanley-1234)
```

---

Replace `YOURPROFILE` and `YOURUSERNAME` with your actual LinkedIn and GitHub handles before pushing. That is the only edit needed.