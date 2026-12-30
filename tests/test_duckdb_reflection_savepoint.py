"""DuckDB must not be sent SQLAlchemy catalog reflection or SAVEPOINTs.

Two defects, one symptom (a write that "succeeds" and is then gone):

* SQLAlchemy 2.1's PostgreSQL column-reflection query joins
  ``pg_catalog.pg_collation``, which DuckDB cannot bind. On DuckDB 2.x a
  failed statement aborts the whole transaction, so every fail-soft
  schema step that reflected columns poisoned the caller's transaction.
* ``Session.begin_nested()`` emits ``SAVEPOINT``, which DuckDB's parser
  rejects. On DuckDB 2.x the rejection aborts the transaction and the
  following COMMIT silently rolls back, so the evidence row vanished.

The tests below pin the observable outcomes (rows exist, chain verifies,
no failure logged, no offending statement sent) rather than the
implementation, plus the other dialects' unchanged behaviour.
"""
from __future__ import annotations

import ast
import logging
import pathlib
import shutil
import types

import pytest

pytest.importorskip("duckdb_engine")

from sqlalchemy import create_engine, event, inspect, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from kya import evidence as ev  # noqa: E402
from kya._portable import (  # noqa: E402
    SAVEPOINTLESS_DIALECTS,
    reflect_columns,
    supports_savepoint,
)
from kya.invocations import ensure_invocations_table, record_invocation  # noqa: E402

TENANT = "11111111-2222-3333-4444-555555555d0c"
_ROOT = pathlib.Path(__file__).resolve().parent.parent

_FAILURE_PHRASES = (
    "agent_key migration FAILED",
    "evidence_row_count reconcile FAILED",
    "evidence_row_count_signature reconcile FAILED",
    "counter-signature backfill FAILED",
    "id-default column probe failed",
)
# What the broken behaviour sent to DuckDB.
_FORBIDDEN_REFLECTION_SQL = ("pg_collation", "pg_attribute")


class _Recorder:
    """Collects every statement the engine sends to the driver."""

    def __init__(self, engine):
        self.statements: list[str] = []
        event.listen(engine, "before_cursor_execute", self._on)

    def _on(self, conn, cursor, statement, parameters, context, executemany):
        self.statements.append(statement)

    def matching(self, *needles: str) -> list[str]:
        return [
            s for s in self.statements
            if any(n.lower() in s.lower() for n in needles)
        ]


@pytest.fixture
def duck():
    engine = create_engine("duckdb:///:memory:")
    rec = _Recorder(engine)
    Session = sessionmaker(bind=engine)
    try:
        yield engine, Session, rec
    finally:
        engine.dispose()


def _fresh_stack(db):
    ensure_invocations_table(db)
    ev.init_evidence_table(db)
    db.commit()


def _new_invocation(db) -> int:
    inv = record_invocation(
        db, tenant_id=TENANT, agent_key="agent-a", mode="hybrid",
        outcome="success",
    )
    db.commit()
    return int(inv)


def _evidence_count(db, inv: int) -> int:
    return db.execute(text(
        "SELECT COUNT(*) FROM kya_evidence "
        "WHERE tenant_id = :t AND invocation_id = :i"
    ), {"t": TENANT, "i": inv}).scalar()


def _counter(db, inv: int):
    return db.execute(text(
        "SELECT evidence_row_count, evidence_row_count_signature "
        "FROM kya_invocations WHERE tenant_id = :t AND id = :i"
    ), {"t": TENANT, "i": inv}).fetchone()


# ── (1) reflect_columns ─────────────────────────────────────────────


_REFLECT_DDL = (
    "CREATE TABLE refl_t ("
    "id INTEGER NOT NULL, "
    "name VARCHAR(32) NOT NULL, "
    "note TEXT, "
    "flag INTEGER DEFAULT 7, "
    "label VARCHAR DEFAULT 'x')"
)
_REFLECT_NAMES = ["id", "name", "note", "flag", "label"]


class TestReflectColumnsDuckDB:
    def test_names_order_and_defaults_of_a_real_table(self, duck):
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text(_REFLECT_DDL))
            cols = reflect_columns(conn, "refl_t")
        assert [c["name"] for c in cols] == _REFLECT_NAMES
        by = {c["name"]: c for c in cols}
        assert by["id"]["default"] is None
        assert by["note"]["default"] is None
        assert by["flag"]["default"] is not None
        assert "7" in str(by["flag"]["default"])
        assert "x" in str(by["label"]["default"])
        for c in cols:
            assert c["type"] is not None
            # Inspector-shaped: the type is a SQLAlchemy type object.
            assert hasattr(c["type"], "compile")

    def test_shape_matches_inspector_on_sqlite(self, duck):
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text(_REFLECT_DDL))
            duck_cols = reflect_columns(conn, "refl_t")
        lite = create_engine("sqlite:///:memory:")
        try:
            with lite.connect() as conn:
                conn.execute(text(_REFLECT_DDL))
                lite_cols = inspect(conn).get_columns("refl_t")
                routed = reflect_columns(conn, "refl_t")
        finally:
            lite.dispose()
        # Same call, same answer on a non-DuckDB dialect.
        assert [
            {k: (repr(v) if k == "type" else v) for k, v in c.items()}
            for c in routed
        ] == [
            {k: (repr(v) if k == "type" else v) for k, v in c.items()}
            for c in lite_cols
        ]
        assert [c["name"] for c in duck_cols] == [c["name"] for c in lite_cols]
        for d, s in zip(duck_cols, lite_cols):
            assert set(d) <= set(s), "extra keys the Inspector never returns"
            assert {"name", "type", "default"} <= set(d)
            assert (d["default"] is None) == (s["default"] is None), d["name"]

    def test_missing_table_returns_empty_list(self, duck):
        """Pinned contract: absent table -> [] (never raises), and the
        connection stays usable (no aborted transaction)."""
        engine, _, _ = duck
        with engine.connect() as conn:
            assert reflect_columns(conn, "no_such_table") == []
            assert reflect_columns(conn, "no_such_table", schema="main") == []
            assert conn.execute(text("SELECT 41 + 1")).scalar() == 42

    def test_schema_argument_selects_the_schema(self, duck):
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text("CREATE SCHEMA other_s"))
            conn.execute(text("CREATE TABLE other_s.sch_t (only_here INTEGER)"))
            conn.execute(text("CREATE TABLE sch_t (in_main INTEGER)"))
            assert [c["name"] for c in reflect_columns(conn, "sch_t")] == ["in_main"]
            assert [
                c["name"] for c in reflect_columns(conn, "sch_t", schema="other_s")
            ] == ["only_here"]

    def test_other_attached_catalog_with_same_table_name_is_not_merged(self, duck):
        """Only the current catalog's table is reflected. A table of the
        same name in an attached database must not add its columns."""
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text("ATTACH ':memory:' AS other_db"))
            conn.execute(text("CREATE TABLE other_db.refl_t (z INTEGER, y TEXT)"))
            conn.commit()  # one transaction may write to only one catalog
            conn.execute(text(_REFLECT_DDL))
            names = [c["name"] for c in reflect_columns(conn, "refl_t")]
        assert names == _REFLECT_NAMES

    def test_table_name_match_is_exact_like_the_inspector(self, duck):
        """DuckDB preserves the case a table was created with; the
        lookup is an exact match, as it is for the Inspector on other
        dialects."""
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text("CREATE TABLE CaseTab (a INTEGER)"))
            assert [c["name"] for c in reflect_columns(conn, "CaseTab")] == ["a"]
            assert reflect_columns(conn, "casetab") == []

    def test_default_schema_is_the_current_schema_not_main(self, duck):
        engine, _, _ = duck
        with engine.connect() as conn:
            conn.execute(text("CREATE SCHEMA s_cur"))
            conn.execute(text("CREATE TABLE sch_cur (in_main INTEGER)"))
            conn.execute(text("CREATE TABLE s_cur.sch_cur (in_cur INTEGER)"))
            conn.execute(text("SET schema = 's_cur'"))
            assert [c["name"] for c in reflect_columns(conn, "sch_cur")] == ["in_cur"]
            assert [
                c["name"] for c in reflect_columns(conn, "sch_cur", schema="main")
            ] == ["in_main"]

    def test_never_sends_catalog_reflection_sql(self, duck):
        engine, _, rec = duck
        with engine.connect() as conn:
            conn.execute(text(_REFLECT_DDL))
            reflect_columns(conn, "refl_t")
            reflect_columns(conn, "no_such_table")
        assert rec.matching("information_schema.columns"), (
            "reflect_columns did not read information_schema on DuckDB"
        )
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []

    def test_does_not_poison_an_open_transaction(self, duck):
        engine, Session, _ = duck
        with Session() as db:
            db.execute(text("CREATE TABLE keep_me (a INTEGER)"))
            db.execute(text("INSERT INTO keep_me VALUES (1)"))
            reflect_columns(db.connection(), "keep_me")
            reflect_columns(db.connection(), "missing")
            db.commit()
        with Session() as db:
            assert db.execute(text("SELECT COUNT(*) FROM keep_me")).scalar() == 1


def _rebuild_without(db, table: str, drop: tuple[str, ...]) -> None:
    """Recreate ``table`` minus ``drop`` columns (DuckDB refuses DROP COLUMN
    on an indexed table, and the indexes go with the old table)."""
    keep = [c["name"] for c in reflect_columns(db.connection(), table)
            if c["name"] not in drop]
    cols = ", ".join(keep)
    db.execute(text(f"CREATE TABLE {table}__old AS SELECT {cols} FROM {table}"))
    db.execute(text(f"DROP TABLE {table}"))
    db.execute(text(f"ALTER TABLE {table}__old RENAME TO {table}"))
    db.commit()


# ── (2) fail-soft schema steps stay quiet ───────────────────────────


def _offending_records(caplog):
    return [
        r for r in caplog.records
        if r.levelno >= logging.WARNING
        and r.name.startswith("kya")
        and any(p in r.getMessage() for p in _FAILURE_PHRASES)
    ]


class TestNoSchemaStepFailuresLogged:
    def test_fresh_duckdb_write_path(self, duck, caplog):
        _, Session, rec = duck
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(
                db, TENANT, inv, "prompt", {"content": "hi"}, role="user",
            )
            ensure_invocations_table(db)  # steady-state second boot
            db.commit()
        bad = _offending_records(caplog)
        assert bad == [], [r.getMessage() for r in bad]
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []

    def test_legacy_table_without_counter_columns_is_upgraded_quietly(
        self, duck, caplog,
    ):
        """A pre-counter table takes the ALTER branches; those branches
        reflect columns first, which is where the transaction used to
        be poisoned."""
        _, Session, rec = duck
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            ensure_invocations_table(db)
            db.commit()
            _rebuild_without(db, "kya_invocations", (
                "evidence_row_count", "evidence_row_count_signature"))
            assert not {"evidence_row_count", "evidence_row_count_signature"} & {
                c["name"] for c in reflect_columns(
                    db.connection(), "kya_invocations")}
            ensure_invocations_table(db)
            db.commit()
            names = {c["name"] for c in reflect_columns(
                db.connection(), "kya_invocations")}
            inv = _new_invocation(db)
        assert {"evidence_row_count", "evidence_row_count_signature"} <= names
        assert inv >= 1
        bad = _offending_records(caplog)
        assert bad == [], [r.getMessage() for r in bad]
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []

    def test_evaluator_name_column_probe_on_legacy_evidence_table(self, duck):
        """The evidence column probe reflects too; with a legacy table it
        must add the column and leave the transaction alive."""
        _, Session, rec = duck
        with Session() as db:
            _fresh_stack(db)
            _rebuild_without(db, "kya_evidence", ("evaluator_name",))
            ev._EVALUATOR_COLUMN_PROBED.clear()
            ev._ensure_evaluator_name_column(db.connection())
            db.commit()
            names = {c["name"] for c in reflect_columns(
                db.connection(), "kya_evidence")}
            assert "evaluator_name" in names
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []

    def test_evaluator_name_probe_column_present_issues_no_alter(self, duck, caplog):
        _, Session, rec = duck
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            _fresh_stack(db)
            ev._EVALUATOR_COLUMN_PROBED.clear()  # url-keyed one-shot cache
            conn = db.connection()
            ev._ensure_evaluator_name_column(conn)
            assert db.execute(text("SELECT 1")).scalar() == 1
            db.commit()
        assert rec.matching("ALTER TABLE kya_evidence") == []
        assert not [r for r in caplog.records
                    if r.name.startswith("kya") and r.levelno >= logging.WARNING
                    and "evaluator_name" in r.getMessage()]
        ev._EVALUATOR_COLUMN_PROBED.clear()

    def test_pending_tool_arguments_probe_present_column_issues_no_alter(self, duck):
        from kya import pending_invocations as pi

        _, Session, rec = duck
        with Session() as db:
            conn = db.connection()
            conn.execute(text(
                f"CREATE TABLE {pi._PENDING_TABLE} (id INTEGER, tool_arguments TEXT)"
            ))
            pi._add_tool_arguments_column_if_missing(conn, "duckdb", "JSON")
            db.execute(text("SELECT 1"))  # transaction still usable
            db.commit()
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []
        assert rec.matching("ALTER TABLE " + pi._PENDING_TABLE) == []

    def test_pending_tool_arguments_probe_adds_missing_column(self, duck, caplog):
        from kya import pending_invocations as pi

        _, Session, rec = duck
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            conn = db.connection()
            conn.execute(text(f"CREATE TABLE {pi._PENDING_TABLE} (id INTEGER)"))
            pi._add_tool_arguments_column_if_missing(conn, "duckdb", "JSON")
            names = [c["name"] for c in reflect_columns(conn, pi._PENDING_TABLE)]
            db.commit()
        assert names == ["id", "tool_arguments"]
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []
        # The probe must have answered "missing" definitively, not fallen
        # back to the blind ALTER path.
        assert not [r for r in caplog.records
                    if "Inspector probe skipped" in r.getMessage()]


# ── (3) evidence survives on DuckDB ─────────────────────────────────


class TestEvidenceOnDuckDB:
    def test_genesis_row_counter_signature_and_chain(self, duck):
        _, Session, _ = duck
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(
                db, TENANT, inv, "prompt", {"content": "hi"}, role="user",
            )
            # genesis anchor + the caller's row
            assert _evidence_count(db, inv) == 2
            kinds = [r[0] for r in db.execute(text(
                "SELECT evidence_kind FROM kya_evidence "
                "WHERE tenant_id = :t AND invocation_id = :i ORDER BY id"
            ), {"t": TENANT, "i": inv}).fetchall()]
            assert kinds == [ev.EVIDENCE_KIND_CHAIN_GENESIS, "prompt"]
            count, sig = _counter(db, inv)
            assert count == 2
            assert sig, "counter signature missing"
            result = ev.verify_chain(db, TENANT, inv)
            assert result["valid"] is True, result
            assert result["checked"] == 2
            assert result["expected_count"] == 2
            assert result["expected_count_signature_verified"] is True

    def test_rows_are_durable_across_sessions(self, duck):
        """The original symptom: the commit reported success and the
        row was gone. Read through a separate session."""
        _, Session, _ = duck
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1}, role="user")
        with Session() as other:
            assert _evidence_count(other, inv) == 2
            assert _counter(other, inv)[0] == 2

    def test_transaction_usable_after_write_and_second_write_chains(self, duck):
        _, Session, _ = duck
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1}, role="user")
            ev.record_evidence(
                db, TENANT, inv, "response", {"c": 2}, role="assistant",
            )
            assert _evidence_count(db, inv) == 3
            assert _counter(db, inv)[0] == 3
            result = ev.verify_chain(db, TENANT, inv)
            assert result["valid"] is True, result
            assert result["checked"] == 3
            assert result["expected_count"] == 3


# ── (4) SAVEPOINT usage per dialect ─────────────────────────────────


def _savepoints(rec):
    return [s for s in rec.statements if "savepoint" in s.lower()]


class TestSavepointUsage:
    def test_duckdb_never_receives_a_savepoint(self, duck):
        _, Session, rec = duck
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1}, role="user")
            ev.record_evidence(db, TENANT, inv, "response", {"c": 2})
        assert _savepoints(rec) == []

    @staticmethod
    def _legacy_sqlite(counter_columns: tuple[str, ...]):
        eng = create_engine("sqlite:///:memory:")
        Session = sessionmaker(bind=eng)
        rec = _Recorder(eng)
        with Session() as db:
            cols = "".join(f", {c} {'INTEGER' if c == 'evidence_row_count' else 'TEXT'}"
                           for c in counter_columns)
            db.execute(text(
                "CREATE TABLE kya_invocations ("
                "id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL" + cols + ")"
            ))
            db.execute(text(
                "INSERT INTO kya_invocations (id, tenant_id) VALUES (1, :t)"
            ), {"t": TENANT})
            ev.init_evidence_table(db)
            db.commit()
        return eng, Session, rec

    def test_sqlite_counter_failure_keeps_the_row_and_rolls_back_only_the_bump(self):
        """The first UPDATE (counter) succeeds, the second (signature
        column missing) fails. The SAVEPOINT must undo the first one and
        leave the evidence row to commit."""
        eng, Session, rec = self._legacy_sqlite(("evidence_row_count",))
        try:
            with Session() as db:
                ev.record_evidence(
                    db, TENANT, 1, "prompt", {"c": 1}, role="user",
                )
            with Session() as other:
                assert _evidence_count(other, 1) == 2  # genesis + row
                n = other.execute(text(
                    "SELECT evidence_row_count FROM kya_invocations WHERE id = 1"
                )).scalar()
                assert not n, (
                    "counter bump was not rolled back with its SAVEPOINT"
                )
            assert _savepoints(rec), "SQLite path no longer uses a SAVEPOINT"
        finally:
            eng.dispose()

    def test_sqlite_missing_both_counter_columns_keeps_the_row(self):
        eng, Session, _ = self._legacy_sqlite(())
        try:
            with Session() as db:
                ev.record_evidence(db, TENANT, 1, "prompt", {"c": 1})
            with Session() as other:
                assert _evidence_count(other, 1) == 2
        finally:
            eng.dispose()

    def test_sqlite_healthy_schema_bumps_counter(self):
        eng, Session, _ = self._legacy_sqlite(
            ("evidence_row_count", "evidence_row_count_signature"))
        try:
            with Session() as db:
                ev.record_evidence(db, TENANT, 1, "prompt", {"c": 1})
            with Session() as other:
                count, sig = _counter(other, 1)
                assert count == 2 and sig
        finally:
            eng.dispose()


# ── (5) supports_savepoint ──────────────────────────────────────────


def _stub(name: str, via_bind: bool = False):
    dialect = types.SimpleNamespace(name=name)
    if via_bind:
        bind = types.SimpleNamespace(dialect=dialect)
        return types.SimpleNamespace(get_bind=lambda: bind)
    return types.SimpleNamespace(dialect=dialect)


class TestSupportsSavepoint:
    @pytest.mark.parametrize("via_bind", [False, True])
    @pytest.mark.parametrize(
        "name,expected",
        [
            ("duckdb", False),
            ("sqlite", True),
            ("postgresql", True),
            ("mysql", True),
        ],
    )
    def test_by_dialect_name(self, name, expected, via_bind):
        assert supports_savepoint(_stub(name, via_bind)) is expected

    def test_savepointless_set_is_exactly_duckdb(self):
        assert tuple(SAVEPOINTLESS_DIALECTS) == ("duckdb",)

    def test_real_session_and_connection(self, duck):
        engine, Session, _ = duck
        with Session() as db:
            assert supports_savepoint(db) is False
            assert supports_savepoint(db.connection()) is False
        lite = create_engine("sqlite:///:memory:")
        try:
            with sessionmaker(bind=lite)() as db:
                assert supports_savepoint(db) is True
        finally:
            lite.dispose()


# ── (6) legacy DuckDB schema takes the pre-flight path ──────────────


class TestLegacyDuckDBPreflight:
    def _legacy(self, Session, counter_columns: tuple[str, ...]):
        with Session() as db:
            cols = "".join(f", {c} {'INTEGER' if c == 'evidence_row_count' else 'VARCHAR'}"
                           for c in counter_columns)
            db.execute(text(
                "CREATE TABLE kya_invocations ("
                "id BIGINT PRIMARY KEY, tenant_id VARCHAR NOT NULL" + cols + ")"
            ))
            db.execute(text(
                "INSERT INTO kya_invocations (id, tenant_id) VALUES (1, :t)"
            ), {"t": TENANT})
            ev.init_evidence_table(db)
            db.commit()

    @pytest.mark.parametrize(
        "present",
        [(), ("evidence_row_count",), ("evidence_row_count_signature",)],
        ids=["no_counter_columns", "only_counter_no_signature",
             "only_signature_no_counter"],
    )
    def test_row_commits_and_transaction_stays_usable(self, duck, present):
        _, Session, rec = duck
        self._legacy(Session, present)
        with Session() as db:
            ev.record_evidence(db, TENANT, 1, "prompt", {"c": 1}, role="user")
            ev.record_evidence(db, TENANT, 1, "response", {"c": 2})
        with Session() as other:
            assert _evidence_count(other, 1) == 3
            if "evidence_row_count" in present:
                assert not other.execute(text(
                    "SELECT evidence_row_count FROM kya_invocations WHERE id = 1"
                )).scalar(), "pre-flight must skip the bump entirely"
        assert _savepoints(rec) == []

    def test_missing_invocations_table_does_not_lose_the_row(self, duck):
        _, Session, _ = duck
        with Session() as db:
            ev.init_evidence_table(db)
            db.commit()
        with Session() as db:
            ev.record_evidence(db, TENANT, 77, "prompt", {"c": 1})
        with Session() as other:
            assert _evidence_count(other, 77) == 2

    def test_healthy_parent_row_missing_is_not_an_error(self, duck):
        """No parent invocation row: the UPDATE matches nothing. Evidence
        still lands (evidence-only ingest)."""
        _, Session, _ = duck
        with Session() as db:
            _fresh_stack(db)
            ev.record_evidence(db, TENANT, 999, "prompt", {"c": 1})
        with Session() as other:
            assert _evidence_count(other, 999) == 2

    def test_counter_columns_present_reports_truthfully(self, duck):
        _, Session, _ = duck
        self._legacy(Session, ("evidence_row_count",))
        with Session() as db:
            assert ev._counter_columns_present(db) is False
            db.execute(text(
                "ALTER TABLE kya_invocations ADD COLUMN "
                "evidence_row_count_signature VARCHAR"
            ))
            assert ev._counter_columns_present(db) is True


# ── (7) unexpected mid-bump errors propagate on DuckDB ──────────────


class TestMidBumpErrorPropagatesOnDuckDB:
    def test_error_is_not_swallowed(self, duck, monkeypatch):
        _, Session, _ = duck

        def boom(*a, **k):
            raise RuntimeError("mid-bump failure")

        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            monkeypatch.setattr(ev, "_bump_counter_and_resign", boom)
            with pytest.raises(RuntimeError, match="mid-bump failure"):
                ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1})
            db.rollback()

    def test_error_is_swallowed_where_a_savepoint_exists(self, monkeypatch):
        """Contrast: on SQLite the same error is absorbed by the
        SAVEPOINT and the row still commits."""
        eng = create_engine("sqlite:///:memory:")
        Session = sessionmaker(bind=eng)

        def boom(*a, **k):
            raise RuntimeError("mid-bump failure")

        try:
            with Session() as db:
                ensure_invocations_table(db)
                ev.init_evidence_table(db)
                db.commit()
                inv = _new_invocation(db)
                monkeypatch.setattr(ev, "_bump_counter_and_resign", boom)
                ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1})
            with Session() as other:
                assert _evidence_count(other, inv) == 2
        finally:
            eng.dispose()


# ── (8) sibling sweep: no reachable reflection on DuckDB ────────────

_BANNED_REFLECTION_CALLS = frozenset({
    "get_columns", "get_multi_columns", "get_indexes", "get_multi_indexes",
    "get_pk_constraint", "get_foreign_keys", "get_unique_constraints",
    "get_check_constraints", "reflect", "reflect_table",
})
# (relative path, enclosing function) -> reason
_REFLECTION_ALLOWED = {
    ("kya/_portable.py", "reflect_columns"):
        "the non-DuckDB branch; DuckDB returns before reaching it",
}
# A begin_nested() is acceptable only inside a function that consults one
# of these gates.
_SAVEPOINT_GATES = ("supports_savepoint", "_SAVEPOINT_DIALECTS")


def _enclosing_functions(tree):
    """Yield (node, innermost enclosing function name or '<module>')."""
    def walk(node, current):
        for child in ast.iter_child_nodes(node):
            name = current
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = child.name
            yield child, name
            yield from walk(child, name)
    yield from walk(tree, "<module>")


def _function_source_map(tree, source):
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.setdefault(node.name, "")
            out[node.name] += ast.get_source_segment(source, node) or ""
    return out


def _scan(root: pathlib.Path, packages=("kya", "kya_gateway")):
    """Return violations as (relpath, line, what)."""
    violations = []
    for pkg in packages:
        for path in sorted((root / pkg).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            funcs = _function_source_map(tree, source)
            for node, fn in _enclosing_functions(tree):
                if not isinstance(node, ast.Call):
                    continue
                attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
                if attr in _BANNED_REFLECTION_CALLS:
                    if (rel, fn) not in _REFLECTION_ALLOWED:
                        violations.append((rel, node.lineno, f"{attr}() in {fn}"))
                elif attr == "begin_nested":
                    if not any(g in funcs.get(fn, "") for g in _SAVEPOINT_GATES):
                        violations.append(
                            (rel, node.lineno, f"ungated begin_nested() in {fn}"))
    return violations


class TestNoReachableReflectionOnDuckDB:
    def test_package_is_clean(self):
        assert _scan(_ROOT) == []

    def test_allow_list_entry_still_exists(self):
        """A stale allow-list entry would hide a rename."""
        tree = ast.parse((_ROOT / "kya/_portable.py").read_text(encoding="utf-8"))
        assert any(
            isinstance(n, ast.FunctionDef) and n.name == "reflect_columns"
            for n in ast.walk(tree)
        )

    @pytest.mark.parametrize(
        "planted,expected",
        [
            ("def f(c):\n    return inspect(c).get_columns('t')\n", "get_columns"),
            ("def f(i):\n    return i.get_indexes('t')\n", "get_indexes"),
            ("def f(db):\n    with db.begin_nested():\n        pass\n",
             "begin_nested"),
        ],
    )
    def test_guard_fires_on_a_planted_call(self, tmp_path, planted, expected):
        for pkg in ("kya", "kya_gateway"):
            shutil.copytree(
                _ROOT / pkg, tmp_path / pkg,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        assert _scan(tmp_path) == [], "copy must start clean"
        (tmp_path / "kya" / "planted_module.py").write_text(planted, encoding="utf-8")
        found = _scan(tmp_path)
        assert len(found) == 1, found
        assert found[0][0] == "kya/planted_module.py"
        assert expected in found[0][2]

    def test_guard_fires_when_the_allowed_function_is_renamed(self, tmp_path):
        for pkg in ("kya", "kya_gateway"):
            shutil.copytree(
                _ROOT / pkg, tmp_path / pkg,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        p = tmp_path / "kya" / "_portable.py"
        p.write_text(
            p.read_text(encoding="utf-8").replace(
                "def reflect_columns(", "def reflect_columns_renamed("),
            encoding="utf-8",
        )
        assert any("get_columns" in v[2] for v in _scan(tmp_path))


# ── (D) a failed bump rolls the DuckDB session back ─────────────────


def _failing_bump(db, *a, **k):
    db.execute(text("SELECT * FROM no_such_table_for_bump"))


class TestFailedBumpRollsBackOnDuckDB:
    def test_raises_session_stays_usable_next_write_succeeds(self, duck, monkeypatch):
        _, Session, _ = duck
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            with monkeypatch.context() as m:
                m.setattr(ev, "_bump_counter_and_resign", _failing_bump)
                with pytest.raises(Exception):
                    ev.record_evidence(db, TENANT, inv, "prompt", {"a": 1})
            # No db.rollback() here: the session itself must be usable.
            assert db.execute(text("SELECT COUNT(*) FROM kya_invocations")).scalar() == 1
            assert _evidence_count(db, inv) == 0  # nothing half-written
            ev.record_evidence(db, TENANT, inv, "prompt", {"a": 2})
            assert _evidence_count(db, inv) == 2  # genesis + the row
            count, sig = _counter(db, inv)
            assert count == 2 and sig
            assert ev.verify_chain(db, TENANT, inv)["valid"] is True
        with Session() as other:
            assert _evidence_count(other, inv) == 2

    @pytest.mark.parametrize("shape", ["shared_session", "scoped_session"])
    def test_swallowing_caller_leaves_a_usable_session(self, duck, monkeypatch, shape):
        """Callers across the package wrap record_evidence in a broad
        except and carry on. What they carry on with must still commit."""
        _, Session, _ = duck

        def swallowing(db):
            try:
                return ev.record_evidence(db, TENANT, inv, "prompt", {"a": 1})
            except Exception:  # noqa: BLE001 - the pattern under test
                return None

        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            monkeypatch.setattr(ev, "_bump_counter_and_resign", _failing_bump)
            if shape == "shared_session":
                assert swallowing(db) is None
                # the caller's next, unrelated write on the same session
                second = record_invocation(
                    db, tenant_id=TENANT, agent_key="agent-b", mode="hybrid",
                    outcome="success",
                )
                db.commit()
                assert int(second) > inv
            else:
                with Session() as scoped:
                    assert swallowing(scoped) is None
                    assert scoped.execute(text("SELECT 1")).scalar() == 1
                    scoped.commit()
        with Session() as other:
            n = other.execute(text("SELECT COUNT(*) FROM kya_invocations")).scalar()
            assert n == (2 if shape == "shared_session" else 1)
            assert _evidence_count(other, inv) == 0

    def test_savepoint_dialect_does_not_roll_back_the_row(self):
        """SQLite keeps the SAVEPOINT guarantee: the failing bump is
        absorbed and the evidence row committed, not rolled back."""
        eng = create_engine("sqlite:///:memory:")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as db:
                ensure_invocations_table(db)
                ev.init_evidence_table(db)
                db.commit()
                inv = _new_invocation(db)
                with pytest.MonkeyPatch.context() as m:
                    m.setattr(ev, "_bump_counter_and_resign", _failing_bump)
                    ev.record_evidence(db, TENANT, inv, "prompt", {"a": 1})
            with Session() as other:
                assert _evidence_count(other, inv) == 2
        finally:
            eng.dispose()


# ── (A) PostgreSQL custom schema (schema= is honoured) ──────────────


@pytest.fixture
def pg_conn():
    import os
    import uuid

    # Same variable the other PostgreSQL-backed suites read; the longer
    # name stays as a fallback for local use.
    url = os.environ.get("KYA_TEST_PG_URL") or os.environ.get(
        "KYA_TEST_POSTGRES_URL", "")
    if not url:
        pytest.skip("KYA_TEST_PG_URL not set")
    if "18432" in url or "veldt_kya" in url:
        pytest.skip("refusing to touch a shared development database")
    from sqlalchemy.engine import make_url

    base = make_url(url)
    dbname = f"duckt_{uuid.uuid4().hex[:10]}_test"
    admin = create_engine(base.set(database="postgres"), isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {dbname}"))
    except Exception as exc:  # noqa: BLE001
        admin.dispose()
        # A configured but unusable server must not turn into a silent
        # pass: that is exactly how a mutation here would survive.
        if os.environ.get("KYA_TEST_ALLOW_PG_UNREACHABLE") == "1":
            pytest.skip(f"PostgreSQL not usable: {type(exc).__name__}")
        pytest.fail(
            f"PostgreSQL is configured but not usable ({type(exc).__name__}); "
            "set KYA_TEST_ALLOW_PG_UNREACHABLE=1 to skip instead"
        )
    eng = create_engine(base.set(database=dbname))
    try:
        with eng.connect() as conn:
            yield conn
            conn.rollback()
    finally:
        eng.dispose()
        with admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {dbname} WITH (FORCE)"))
        admin.dispose()


class TestPostgresCustomSchema:
    def test_reflect_columns_honours_schema(self, pg_conn):
        pg_conn.execute(text("CREATE SCHEMA duckt_s"))
        pg_conn.execute(text("CREATE TABLE same_name (in_public INTEGER)"))
        pg_conn.execute(text("CREATE TABLE duckt_s.same_name (in_custom INTEGER, more TEXT)"))
        assert [c["name"] for c in reflect_columns(pg_conn, "same_name", schema="duckt_s")] == [
            "in_custom", "more"]
        assert [c["name"] for c in reflect_columns(pg_conn, "same_name")] == ["in_public"]

    def test_agent_key_migration_reads_the_custom_schema(self, pg_conn, monkeypatch):
        from kya import invocations as inv_mod

        table = inv_mod._AGENT_KEY_MIGRATIONS[0][0]
        pg_conn.execute(text("CREATE SCHEMA duckt_s"))
        pg_conn.execute(text(f"CREATE TABLE duckt_s.{table} (agent_key VARCHAR(100))"))
        # Same table in the default schema, already wide: reflecting the
        # wrong schema would conclude "wide enough" and migrate nothing.
        pg_conn.execute(text(
            f"CREATE TABLE {table} (agent_key VARCHAR({inv_mod.AGENT_KEY_LEN}))"))
        monkeypatch.setattr(inv_mod, "_PG_SCHEMA", "duckt_s")
        inv_mod._migrate_agent_key_width(pg_conn)
        width = pg_conn.execute(text(
            "SELECT character_maximum_length FROM information_schema.columns "
            "WHERE table_schema = 'duckt_s' AND table_name = :t "
            "AND column_name = 'agent_key'"), {"t": table}).scalar()
        assert width == inv_mod.AGENT_KEY_LEN


# ── release metadata ────────────────────────────────────────────────


def _changelog_section(version: str) -> str:
    path = _ROOT / "CHANGELOG.md"
    if not path.exists():
        pytest.skip("CHANGELOG.md not present")
    text_ = path.read_text(encoding="utf-8")
    start = text_.index(f"## [{version}]")
    nxt = text_.find("\n## [", start + 1)
    return text_[start: nxt if nxt != -1 else len(text_)]


class TestReleaseMetadata:
    def test_changelog_names_tzdata_not_pytz(self):
        fixed = _changelog_section("0.5.13")
        assert "tzdata" in fixed
        assert "pytz" not in fixed

    def test_ci_deselects_only_the_environmental_tests(self):
        wf = _ROOT / ".github" / "workflows" / "build.yml"
        if not wf.exists():
            pytest.skip("workflow file not present")
        body = wf.read_text(encoding="utf-8")
        assert "test_delegation_overrides" not in body
        assert "tests/test_did_web.py" in body
        assert "tests/test_hooks_snapshot.py" in body


# ── file-backed DuckDB (the catalog is the file stem, not "memory") ──


@pytest.fixture
def duck_file(tmp_path):
    engine = create_engine(f"duckdb:///{(tmp_path / 'kya_file_catalog.duckdb').as_posix()}")
    rec = _Recorder(engine)
    try:
        yield engine, sessionmaker(bind=engine), rec
    finally:
        engine.dispose()


class TestFileBackedDuckDB:
    def test_catalog_is_not_memory(self, duck_file):
        engine, _, _ = duck_file
        with engine.connect() as conn:
            assert conn.execute(text("SELECT current_database()")).scalar() == "kya_file_catalog"

    def test_reflect_columns_on_a_file_database(self, duck_file):
        engine, _, _ = duck_file
        with engine.connect() as conn:
            conn.execute(text(_REFLECT_DDL))
            assert [c["name"] for c in reflect_columns(conn, "refl_t")] == _REFLECT_NAMES
            assert reflect_columns(conn, "no_such_table") == []

    def test_evidence_write_counter_and_chain(self, duck_file, caplog):
        _, Session, rec = duck_file
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1}, role="user")
            ev.record_evidence(db, TENANT, inv, "response", {"c": 2})
        with Session() as other:
            assert _evidence_count(other, inv) == 3
            count, sig = _counter(other, inv)
            assert count == 3 and sig
            result = ev.verify_chain(other, TENANT, inv)
            assert result["valid"] is True, result
            assert result["expected_count"] == 3
        assert _offending_records(caplog) == []
        assert rec.matching(*_FORBIDDEN_REFLECTION_SQL) == []
        assert _savepoints(rec) == []

    def test_legacy_table_preflight_on_a_file_database(self, duck_file):
        _, Session, _ = duck_file
        with Session() as db:
            db.execute(text(
                "CREATE TABLE kya_invocations ("
                "id BIGINT PRIMARY KEY, tenant_id VARCHAR NOT NULL)"))
            db.execute(text(
                "INSERT INTO kya_invocations (id, tenant_id) VALUES (1, :t)"),
                {"t": TENANT})
            ev.init_evidence_table(db)
            db.commit()
            assert ev._counter_columns_present(db) is False
        with Session() as db:
            ev.record_evidence(db, TENANT, 1, "prompt", {"c": 1})
        with Session() as other:
            assert _evidence_count(other, 1) == 2


# ── a failure on the SECOND bump (genesis already succeeded) ────────


class TestSecondBumpFailure:
    def test_only_the_non_genesis_bump_fails(self, duck, monkeypatch):
        _, Session, _ = duck
        real = ev._bump_counter_and_resign
        calls = {"n": 0}

        def flaky(db, *a, **k):
            calls["n"] += 1
            if calls["n"] == 2:
                db.execute(text("SELECT * FROM no_such_table_second_bump"))
            return real(db, *a, **k)

        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            monkeypatch.setattr(ev, "_bump_counter_and_resign", flaky)
            with pytest.raises(Exception):
                ev.record_evidence(db, TENANT, inv, "prompt", {"a": 1})
            assert calls["n"] == 2
            # genesis was committed before the failing bump
            assert _evidence_count(db, inv) == 1
            assert _counter(db, inv)[0] == 1
            # the session is usable and the next write chains correctly
            ev.record_evidence(db, TENANT, inv, "prompt", {"a": 2})
            assert _evidence_count(db, inv) == 2
            assert _counter(db, inv)[0] == 2
            assert ev.verify_chain(db, TENANT, inv)["valid"] is True

    def test_swallowing_caller_after_a_second_bump_failure(self, duck, monkeypatch):
        _, Session, _ = duck
        real = ev._bump_counter_and_resign
        calls = {"n": 0}

        def flaky(db, *a, **k):
            calls["n"] += 1
            if calls["n"] == 2:
                db.execute(text("SELECT * FROM no_such_table_second_bump"))
            return real(db, *a, **k)

        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            monkeypatch.setattr(ev, "_bump_counter_and_resign", flaky)
            try:
                ev.record_evidence(db, TENANT, inv, "prompt", {"a": 1})
            except Exception:  # noqa: BLE001 - the pattern under test
                pass
            second = record_invocation(
                db, tenant_id=TENANT, agent_key="agent-b", mode="hybrid",
                outcome="success",
            )
            db.commit()
            assert int(second) > inv


# ── reflection failures are not swallowed on other dialects ─────────


class TestReflectionErrorsPropagate:
    def test_non_duckdb_failure_is_raised(self, monkeypatch):
        import sqlalchemy

        def broken(*a, **k):
            raise RuntimeError("reflection unavailable")

        monkeypatch.setattr(sqlalchemy, "inspect", broken)
        eng = create_engine("sqlite:///:memory:")
        try:
            with eng.connect() as conn:
                with pytest.raises(RuntimeError, match="reflection unavailable"):
                    reflect_columns(conn, "anything")
        finally:
            eng.dispose()

    def test_non_duckdb_missing_table_is_the_inspectors_own_answer(self):
        eng = create_engine("sqlite:///:memory:")
        try:
            with eng.connect() as conn:
                # whatever the Inspector does, reflect_columns does the same
                try:
                    expected = inspect(conn).get_columns("nope")
                except Exception as exc:  # noqa: BLE001
                    with pytest.raises(type(exc)):
                        reflect_columns(conn, "nope")
                else:
                    assert reflect_columns(conn, "nope") == expected
        finally:
            eng.dispose()


# ── tenant isolation of the counter bump ────────────────────────────

OTHER_TENANT = "99999999-2222-3333-4444-555555555d0c"


@pytest.fixture(params=["duckdb", "sqlite"])
def any_backend(request):
    engine = create_engine(
        "duckdb:///:memory:" if request.param == "duckdb" else "sqlite:///:memory:")
    try:
        yield sessionmaker(bind=engine)
    finally:
        engine.dispose()


class TestCounterBumpIsTenantScoped:
    def test_other_tenant_cannot_move_this_tenants_counter(self, any_backend):
        Session = any_backend
        with Session() as db:
            _fresh_stack(db)
            inv = _new_invocation(db)
            ev.record_evidence(db, TENANT, inv, "prompt", {"c": 1}, role="user")
            before = _counter(db, inv)
            assert before[0] == 2 and before[1]
            # A different tenant writes evidence naming the same invocation id.
            ev.record_evidence(db, OTHER_TENANT, inv, "prompt", {"c": 9})
            assert _counter(db, inv) == before, "foreign tenant moved the counter"
            result = ev.verify_chain(db, TENANT, inv)
            assert result["valid"] is True, result
            assert result["expected_count"] == 2

    def test_same_invocation_id_under_two_tenants_without_a_primary_key(
        self, any_backend,
    ):
        """A legacy table with no unique id can hold the same id under two
        tenants. The counter and its signature must still be read and
        written per tenant, so each chain verifies on its own."""
        Session = any_backend
        with Session() as db:
            db.execute(text(
                "CREATE TABLE kya_invocations ("
                "id BIGINT NOT NULL, tenant_id VARCHAR NOT NULL, "
                "evidence_row_count INTEGER, "
                "evidence_row_count_signature VARCHAR)"))
            # The other tenant's row is stored first on purpose.
            for tenant in (OTHER_TENANT, TENANT):
                db.execute(text(
                    "INSERT INTO kya_invocations (id, tenant_id) "
                    "VALUES (7, :t)"), {"t": tenant})
            ev.init_evidence_table(db)
            db.commit()
            ev.record_evidence(db, TENANT, 7, "prompt", {"c": 1})
            ev.record_evidence(db, OTHER_TENANT, 7, "prompt", {"c": 2})
            ev.record_evidence(db, TENANT, 7, "response", {"c": 3})
            rows = {
                r[0]: (r[1], r[2]) for r in db.execute(text(
                    "SELECT tenant_id, evidence_row_count, "
                    "evidence_row_count_signature FROM kya_invocations"
                )).fetchall()
            }
            assert rows[TENANT][0] == 3
            assert rows[OTHER_TENANT][0] == 2
            assert rows[TENANT][1] and rows[OTHER_TENANT][1]
            assert rows[TENANT][1] != rows[OTHER_TENANT][1]
            for tenant, n in ((TENANT, 3), (OTHER_TENANT, 2)):
                result = ev.verify_chain(db, tenant, 7)
                assert result["valid"] is True, (tenant, result)
                assert result["expected_count"] == n
                assert result["expected_count_signature_verified"] is True


# ── invocations id default on DuckDB starts after the existing rows ─


class TestInvocationsIdSequenceOnDuckDB:
    @staticmethod
    def _bare_table(db, ids):
        """A pre-default table: no secondary indexes, so DuckDB can attach
        the default."""
        db.execute(text(
            "CREATE TABLE kya_invocations ("
            "id BIGINT NOT NULL, tenant_id VARCHAR NOT NULL)"))
        for i in ids:
            db.execute(text(
                "INSERT INTO kya_invocations (id, tenant_id) VALUES (:i, :t)"),
                {"i": i, "t": TENANT})
        db.commit()

    @staticmethod
    def _next_id(db):
        db.execute(text(
            "INSERT INTO kya_invocations (tenant_id) VALUES (:t)"), {"t": TENANT})
        db.commit()
        return db.execute(text(
            "SELECT MAX(id) FROM kya_invocations")).scalar()

    @pytest.mark.parametrize(
        "existing,expected",
        [((1, 2, 3), 4), ((), 1), ((1, 5, 9), 10)],
        ids=["contiguous", "empty", "gap"],
    )
    def test_server_assigned_id_follows_the_highest_existing(
        self, duck, caplog, existing, expected,
    ):
        _, Session, _ = duck
        caplog.set_level(logging.DEBUG)
        with Session() as db:
            self._bare_table(db, existing)
            ensure_invocations_table(db)
            db.commit()
            assert self._next_id(db) == expected
        assert _offending_records(caplog) == []

    def test_second_call_is_idempotent(self, duck):
        _, Session, _ = duck
        with Session() as db:
            self._bare_table(db, (1, 2, 3))
            ensure_invocations_table(db)
            db.commit()
            assert self._next_id(db) == 4
            ensure_invocations_table(db)  # must not move the sequence back
            db.commit()
            assert self._next_id(db) == 5
            ids = [r[0] for r in db.execute(text(
                "SELECT id FROM kya_invocations ORDER BY id")).fetchall()]
            assert ids == [1, 2, 3, 4, 5]

    def test_indexed_table_keeps_orm_writes_working(self, duck):
        """With the standard indexes the default is deliberately skipped;
        ORM inserts supply their own ids and must keep working."""
        _, Session, _ = duck
        with Session() as db:
            ensure_invocations_table(db)
            db.commit()
            first = _new_invocation(db)
            second = _new_invocation(db)
            assert second > first
            ensure_invocations_table(db)
            db.commit()
            assert _new_invocation(db) > second
