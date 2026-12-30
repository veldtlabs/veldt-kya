"""No test may default to a shared local database or carry credentials.

An unset variable must mean "skip", never "connect to whatever happens to
be listening on the usual developer port". Suites in this repo create and
drop tables in whatever database they are pointed at.
"""
from __future__ import annotations

import pathlib
import re

_TESTS = pathlib.Path(__file__).resolve().parent

# Files that legitimately name these strings: this guard, the module that
# refuses the port, and the suites that drive the already-running demo
# stack. Those three are skipped unless KYA_TEST_DEMO_STACK=1 is set,
# because the gateway they call writes invocation, evidence and pending
# rows into the stack's own persistent database.
_ALLOWED = {
    "test_no_dev_cluster_defaults.py",
    "test_duckdb_reflection_savepoint.py",
    "test_mcp_tools_ref_wave_e2e.py",
    "test_mcp_tools_ref_flag_for_review.py",
    "test_policy_decide.py",
}
_NEEDLES = ("18432", "15432", "13306", "veldt_kya_2026", "kya_test_2026")


# The only accepted shape: a condition that tests a URL variable FOR the
# port in order to refuse it. Everything else naming a needle is flagged,
# whatever its comment says.
_REFUSAL = re.compile(r'^\s*(if|elif|assert)\b[^=]*"18432" in [A-Za-z_]\w*')
_OTHER_NEEDLES = tuple(n for n in _NEEDLES if n != "18432")


def _scan(root: pathlib.Path) -> list[str]:
    offenders = []
    for path in sorted(root.rglob("*.py")):
        if path.name in _ALLOWED:
            continue
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not any(n in line for n in _NEEDLES):
                continue
            if _REFUSAL.match(line) and not any(n in line for n in _OTHER_NEEDLES):
                continue
            offenders.append(f"{path.relative_to(root).as_posix()}:{lineno}")
    return offenders


def test_no_test_file_defaults_to_a_shared_database_or_embeds_credentials():
    assert _scan(_TESTS) == [], (
        "these tests name a shared local database or a committed "
        "credential; read an environment variable with no default instead"
    )


def test_demo_stack_suites_are_opt_in():
    for name in ("test_mcp_tools_ref_wave_e2e.py",
                 "test_mcp_tools_ref_flag_for_review.py",
                 "test_policy_decide.py"):
        src = (_TESTS / name).read_text(encoding="utf-8")
        assert "KYA_TEST_DEMO_STACK" in src, name


def test_a_comment_cannot_exempt_a_planted_default(tmp_path):
    lines = [
        'X = "postgresql://u@localhost:18432/db"  # refuse nothing',
        'X = "postgresql://u@localhost:15432/db"  # refuse nothing',
        'X = "mysql://u@localhost:13306/db"  # refuse nothing',
        'X = "veldt_kya_2026"  # refuse nothing',
        'X = "kya_test_2026"  # refuse nothing',
        'if "18432" in url or "15432" in url:  # refuse',
    ]
    for i, line in enumerate(lines):
        (tmp_path / f"test_p{i}.py").write_text(line + "\n", encoding="utf-8")
    assert len(_scan(tmp_path)) == len(lines)
    (tmp_path / "ok.py").write_text(
        'if "18432" in url:\n    pass\n', encoding="utf-8")
    assert len(_scan(tmp_path)) == len(lines)


def test_scan_finds_a_planted_default(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "test_planted.py").write_text(
        'URL = "mysql://u:p@localhost:13306/x"\n', encoding="utf-8")
    assert _scan(tmp_path) == ["sub/test_planted.py:1"]
