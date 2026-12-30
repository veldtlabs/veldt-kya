"""No test may default to the shared development database cluster.

An unset variable must mean "skip", never "connect to whatever happens to
be listening on the usual developer port". Suites in this repo create and
drop tables in whatever database they are pointed at.
"""
from __future__ import annotations

import pathlib

_TESTS = pathlib.Path(__file__).resolve().parent

# Files that legitimately name the port: this guard, the module that
# refuses it, and the suites that drive the already-running demo stack
# (they only read the stack's own tables and skip when it is absent).
_ALLOWED = {
    "test_no_dev_cluster_defaults.py",
    "test_duckdb_reflection_savepoint.py",
    "test_mcp_tools_ref_wave_e2e.py",
    "test_mcp_tools_ref_flag_for_review.py",
    "test_policy_decide.py",
}
_NEEDLES = ("18432",)


def test_no_test_file_defaults_to_the_shared_cluster():
    offenders = []
    for path in sorted(_TESTS.glob("*.py")):
        if path.name in _ALLOWED:
            continue
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if any(n in line for n in _NEEDLES):
                # A guard that REFUSES the port is the opposite of a default.
                if '"18432" in' in line or "refus" in line.lower():
                    continue
                offenders.append(f"{path.name}:{lineno}")
    assert offenders == [], (
        "these tests name the shared development cluster; use an "
        f"environment variable with no default instead: {offenders}"
    )
