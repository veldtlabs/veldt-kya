"""
Invocation tracking — per-call mode + outcome + event/ingest timeline.

Captures the per-call mode that was actually exercised plus the outcome.
Solves three problems:

1. CONFIG vs ACTUAL gap — an agent configured `human_loop="hybrid"` might
   actually run autonomous 90% of the time. EU AI Act Art. 14 wants
   evidence of EXERCISED oversight, not just declared mode.

2. PARALLEL multi-agent visibility — `parent_invocation_id` + `correlation_id`
   let an operator reconstruct the call tree across simultaneous agents.

3. EVENT-TIME vs INGEST-TIME separation — `occurred_at` is when the agent
   says the invocation happened (caller wall-clock); `ingested_at` is when
   KYA's storage captured it (server wall-clock). The delta
   `ingested_at - occurred_at` exposes pipeline lag, clock skew, or — with
   independent OTel span correlation — tampering. Without two timestamps
   you lose the audit signal.

Storage
-------
kya_invocations:
    id, tenant_id, agent_key, principal_kind, principal_id,
    mode, outcome, duration_ms,
    parent_invocation_id, correlation_id,
    occurred_at,   -- caller-supplied event time
    ingested_at,   -- server-side now() at INSERT (always)
    started_at,    -- optional fine-grained agent-runtime start
    ended_at       -- optional fine-grained agent-runtime end

Portable across PostgreSQL, SQLite, DuckDB, MySQL via SQLAlchemy ORM.
"""

import logging
import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from ._schema_gate import schema_init_enabled
from .canonicals import (
    CANONICAL_OUTCOMES as _CANONICAL_OUTCOMES,
)
from .canonicals import (
    NON_TERMINAL_OUTCOMES,
    OUTCOME_IN_PROGRESS,  # noqa: F401 — re-exported by kya/__init__.py
    OUTCOME_PENDING,  # noqa: F401 — re-exported by kya/__init__.py
    TERMINAL_OUTCOMES,
)

#: Width of every ``agent_key``-shaped column.
#:
#: Sized for the widest DID method in practical use: ``did:jwk`` runs
#: ~175 chars, ``did:web`` with deep paths longer still. ``did:key`` --
#: the common case -- is 56. The original 100 rejected all of them on
#: Postgres and MySQL.
#:
#: Note the cost on MySQL: at utf8mb4 this is 2048 bytes, two thirds of
#: the 3072-byte index limit, so two such columns cannot sit unprefixed
#: in one index. See the ``mysql_length`` prefixes in _legacy_tables.
AGENT_KEY_LEN = 512

#: Prefix used when an index over an agent-key column would exceed
#: MySQL's 3072-byte key limit. Past the method prefix of every DID
#: in use, so the index stays selective.
_INDEX_PREFIX_LEN = 64


try:
    from sqlalchemy import (
        BigInteger,
        DateTime,
        Index,
        Integer,
        Sequence,
        String,
        Text,
        func,
        select,
        text,
    )
    from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

    _HAS_SQLALCHEMY = True
except ImportError:  # pragma: no cover
    _HAS_SQLALCHEMY = False


logger = logging.getLogger(__name__)


VALID_MODES = {
    "none",
    "in_the_loop",
    "hybrid",
    "on_the_loop",
    "autonomous",
    "observed",
}

# ---------------------------------------------------------------------
# VALID_OUTCOMES — the full invocation-lifecycle vocabulary.
#
# Transient (non-terminal) states — the invocation exists but no final
# disposition has been recorded:
#   * ``OUTCOME_PENDING``      — invocation recorded BEFORE policy
#                                evaluation runs (pre-policy audit trail
#                                emitted by ``kya_gateway.server.
#                                _record_invocation_pre_policy``). Also
#                                used by external approval queue writers
#                                that reserve an id before the human /
#                                external system decides. Updated to a
#                                terminal outcome after the decision.
#   * ``OUTCOME_IN_PROGRESS``  — agent is actively executing. Surfaced
#                                by ``active_parallel_invocations``.
#                                Updated to a terminal outcome when the
#                                run completes.
#
# Terminal outcomes — the invocation reached a final state and will not
# transition further:
#   * ``success``    — completed as intended.
#   * ``failure``    — completed but returned a caller-visible failure.
#   * ``refused``    — the agent refused the requested action.
#   * ``denied``     — policy / RBAC / delegation denied the action.
#   * ``blocked``    — a gate (payload cap, rate limit, replay-detect,
#                      delegation-policy block) short-circuited the call.
#   * ``error``      — internal error (agent crash, transport failure).
#   * ``throttled``  — token bucket / rate limiter refused the call.
#   * ``partial``    — completed with degraded / incomplete result.
#
# XREF: ``kya.tenant_budget._VALID_OUTCOMES`` is a NARROWER billing-
# scoped subset ``{success, failure, refused, partial, unknown}``. The
# two vocabularies are intentionally distinct — billing only cares about
# billable outcomes and defensively coerces the rest to ``"unknown"``;
# invocation tracking cares about the full lifecycle. See the docstring
# above ``_VALID_OUTCOMES`` in ``tenant_budget.py`` for the rationale.
# ---------------------------------------------------------------------
VALID_OUTCOMES = _CANONICAL_OUTCOMES


def _require_sqlalchemy() -> None:
    if not _HAS_SQLALCHEMY:
        raise RuntimeError(
            "kya.invocations requires SQLAlchemy. Install with: "
            "pip install 'veldt-kya[persistence]' or 'pip install sqlalchemy'."
        )


# Schema qualifier — PG only; SDK consumers on SQLite/MySQL/DuckDB get the
# default namespace.
_PG_SCHEMA = os.getenv("KYA_VERSIONS_SCHEMA") or None


if _HAS_SQLALCHEMY:

    class _Base(DeclarativeBase):
        pass

    # Portable autoincrement via explicit Sequence + dialect-variant id type:
    #   SQLite   — Sequence ignored; INTEGER PRIMARY KEY autoincrements
    #              via rowid alias (needs Integer, not BigInteger)
    #   MySQL    — Sequence ignored; BIGINT AUTO_INCREMENT
    #   PG       — emitted as a bare `id BIGINT NOT NULL`
    #   DuckDB   — likewise
    #
    # On the last two the Sequence does NOT become a column DEFAULT.
    # SQLAlchemy creates the sequence separately and pre-fetches nextval
    # CLIENT-SIDE, so ORM inserts supply id themselves and work fine --
    # which is exactly why this went unnoticed. Any other writer (raw
    # SQL, psql, a bulk loader, another service, a migration) omitting
    # id hits a NOT NULL violation.
    #
    # _reconcile_invocations_id_default() attaches the DEFAULT after
    # create, for fresh and pre-existing databases alike.
    _INV_SEQ = Sequence("kya_invocations_id_seq")

    class Invocation(_Base):
        __tablename__ = "kya_invocations"

        id: Mapped[int] = mapped_column(
            BigInteger().with_variant(Integer(), "sqlite"),
            _INV_SEQ,
            primary_key=True,
            autoincrement=True,
        )

        tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
        # 512 chars: covers did:jwk (~175 chars), did:web with deep paths,
        # and any UUID/short-hash internal identifier. 100 chars was the
        # original tight default and rejected DID-shaped principals
        # outright on Postgres / MySQL (SQLite silently accepted).
        agent_key: Mapped[str] = mapped_column(String(AGENT_KEY_LEN), nullable=False)
        principal_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
        principal_id: Mapped[str | None] = mapped_column(Text, nullable=True)

        mode: Mapped[str] = mapped_column(String(20), nullable=False)
        outcome: Mapped[str] = mapped_column(String(20), nullable=False)
        duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

        parent_invocation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
        correlation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

        # Event time — caller-supplied wall-clock from the agent runtime.
        # If absent, the caller's record-time is used (still useful as a
        # lower bound on when the event happened).
        occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
        # Ingest time — KYA's storage clock at INSERT. Always server-set.
        # Delta `ingested_at - occurred_at` = pipeline-lag audit signal.
        ingested_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True),
            server_default=func.now(),
            nullable=False,
        )

        # Optional fine-grained timestamps from agent runtime.
        started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
        ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

        # Tamper-detection anchor: monotonically incremented by
        # record_evidence for each row written on this invocation's
        # chain. verify_chain compares len(rows) against this value —
        # a mismatch means rows were deleted from the tail (or the
        # entire chain wiped) even though the surviving rows still
        # HMAC-verify against each other. Nullable so legacy
        # invocations (rows written before this column existed) and
        # ingest paths that write evidence WITHOUT a parent
        # invocation row still verify with the pre-anchor semantics.
        evidence_row_count: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)

        # Counter-forgery guard: HMAC signature over the current
        # (tenant_id, invocation_id, evidence_row_count) tuple, computed
        # with the evidence signing key. record_evidence updates this
        # in the same SAVEPOINT that bumps evidence_row_count, so an
        # attacker with UPDATE on kya_invocations who deletes evidence
        # rows AND rewrites evidence_row_count to match cannot also
        # forge a matching signature without the signing key. Nullable
        # so pre-signature deployments (evidence_row_count set but
        # signature absent) fall through to the row-count-only anchor
        # semantics as a migration bridge.
        evidence_row_count_signature: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

        __table_args__ = (
            Index(
                "idx_kya_inv_tenant_agent_occurred",
                "tenant_id",
                "agent_key",
                "occurred_at",
            ),
            Index("idx_kya_inv_correlation", "correlation_id"),
            Index("idx_kya_inv_parent", "parent_invocation_id"),
        )


def _bind_schema(bind) -> None:
    table = Invocation.__table__
    target = _PG_SCHEMA if bind.dialect.name == "postgresql" else None
    if table.schema != target:
        table.schema = target


def ensure_invocations_table(db) -> None:
    """Create kya_invocations + indexes if absent. Idempotent.

    Schema selection is dialect-aware: PostgreSQL deployments land in
    the configured KYA schema (default: dialect's default; override
    via KYA_VERSIONS_SCHEMA env var); SQLite/MySQL/DuckDB get the
    table in the default namespace.

    Also runs an idempotent migration for the `agent_key` column —
    pre-0.2.4 deployments had `VARCHAR(100)` which rejects DID URIs
    (did:jwk ~175 chars). The migration widens to VARCHAR(512) on
    Postgres / MySQL; SQLite has no enforced width and DuckDB's ALTER
    is best-effort.
    """
    # Runtime DDL gate — see kya/_schema_gate.py.
    if not schema_init_enabled():
        return
    _require_sqlalchemy()
    conn = db.connection()
    _bind_schema(conn.engine)
    _Base.metadata.create_all(bind=conn, tables=[Invocation.__table__])
    _migrate_agent_key_width(conn)
    _reconcile_invocations_id_default(conn)
    _reconcile_evidence_row_count_column(conn)
    _reconcile_evidence_row_count_signature_column(conn)


# Tables + columns whose `agent_key`-shaped field was originally
# VARCHAR(100) and needs widening to 512 to accommodate DID URIs.
# Add new entries here as more tables are audited.
#
# Tuple: (table, column, mysql_null_clause)
_AGENT_KEY_MIGRATIONS = [
    ("kya_invocations", "agent_key", "NOT NULL"),
    # Part of the composite PK (tenant_id, agent_key, version_no), so
    # the ALTER rebuilds that index -- fine, the fail-soft step below
    # contains a failure. Omitted here originally, which is why DID
    # agents never appeared in the catalogue.
    ("agent_versions", "agent_key", "NOT NULL"),
    ("kya_agent_aliases", "canonical_agent_key", "NOT NULL"),
    ("kya_redteam_campaigns", "agent_key", "NOT NULL"),
    ("kya_redteam_findings", "agent_key", "NOT NULL"),
    ("kya_redteam_runs", "agent_key", "NOT NULL"),
    ("kya_redteam_targets", "agent_key", "NOT NULL"),
    ("kya_weight_suggestions", "agent_key", "NULL"),
    ("kya_delegation_violations", "parent_agent_key", "NULL"),
    ("kya_delegation_violations", "sub_agent_key", "NULL"),
    ("kya_delegation_policy_overrides", "parent_agent_key", "NULL"),
    ("kya_delegation_policy_overrides", "sub_agent_key", "NULL"),
]


def _reprefix_mysql_indexes(conn, qualified, table, column, log) -> None:
    """Re-create any index over ``column`` with a 64-char prefix.

    MySQL caps an index key at 3072 bytes. At utf8mb4 an
    ``AGENT_KEY_LEN`` column is 2048, so two of them in one index blow
    the cap and the widening ALTER fails with errno 1071 -- leaving the
    column narrow and DID principals rejected, quietly.

    64 chars is past the method prefix of every DID in use, so the
    rebuilt index stays selective.
    """
    # Gated directly, not just via the caller: this issues DDL, and a
    # saas deployment must be able to switch every DDL path off.
    if not schema_init_enabled():
        return
    from sqlalchemy import text as _text

    rows = conn.execute(_text(f"SHOW INDEX FROM {qualified}")).fetchall()
    by_name: dict[str, list] = {}
    for r in rows:
        m = r._mapping
        if m["Key_name"] == "PRIMARY":
            continue
        by_name.setdefault(m["Key_name"], []).append(m)

    for name, cols in by_name.items():
        if not any(c["Column_name"] == column for c in cols):
            continue
        cols.sort(key=lambda c: c["Seq_in_index"])

        # UNIQUE is a CONSTRAINT, not a hint. Rebuilding a unique index
        # as an ordinary one silently permits duplicate rows -- and a
        # prefix index enforces uniqueness on the PREFIX, which is a
        # different and weaker guarantee than the operator declared.
        # Refuse rather than quietly weaken it: leaving the ALTER to
        # fail is recoverable and loud, a lost constraint is neither.
        is_unique = any(int(c["Non_unique"]) == 0 for c in cols)
        if is_unique:
            log.error(
                "[KYA-INV] REFUSING to rebuild UNIQUE index %s on %s: "
                "re-creating it with a %d-char prefix would enforce "
                "uniqueness on the prefix rather than the whole value. "
                "%s.%s stays narrow and long identifiers will still be "
                "rejected. Widen it by hand, or drop the constraint "
                "deliberately.",
                name, table, _INDEX_PREFIX_LEN, table, column,
            )
            continue

        parts = []
        for c in cols:
            # Prefix every agent-key-shaped member, not just the one
            # being widened: its siblings are usually just as wide.
            if "agent_key" in c["Column_name"]:
                parts.append(f"`{c['Column_name']}`({_INDEX_PREFIX_LEN})")
            else:
                parts.append(f"`{c['Column_name']}`")
        conn.execute(_text(f"DROP INDEX `{name}` ON {qualified}"))
        try:
            conn.execute(_text(
                f"CREATE INDEX `{name}` ON {qualified} ({', '.join(parts)})"))
        except Exception:
            # DROP and CREATE are separate statements and MySQL commits
            # each implicitly, so a failure here leaves the table
            # without the index. Say so: the next boot finds the column
            # already wide and skips this path entirely, so nothing
            # rebuilds it on its own.
            log.error(
                "[KYA-INV] index %s on %s was DROPPED and could not be "
                "re-created. The table is missing that index and no "
                "later boot will restore it -- re-create it by hand.",
                name, table,
            )
            raise
        log.info("[KYA-INV] rebuilt %s.%s with prefixes to fit the "
                 "MySQL key limit", table, name)


def _migrate_agent_key_width(conn) -> None:
    """Idempotently widen `agent_key`-shaped columns to VARCHAR(512).

    Dialect-aware; fails soft per table if the introspection or ALTER
    raises (e.g. table absent because the legacy module isn't loaded,
    DuckDB versions that don't support ALTER COLUMN TYPE) so existing
    deployments aren't broken by the upgrade.

    Respects KYA's PG schema override (KYA_VERSIONS_SCHEMA) so customers
    running KYA tables in a non-public schema still get migrated.
    """
    import logging

    from sqlalchemy import inspect as _inspect

    from ._portable import reflect_columns
    log = logging.getLogger(__name__)
    try:
        dialect = conn.engine.dialect.name
        insp = _inspect(conn)
    except Exception as exc:
        log.warning("[KYA-INV] migration introspection failed: %s", exc)
        return

    # Custom PG schema support — `get_columns(name)` defaults to the
    # default schema (typically `public`). When KYA_VERSIONS_SCHEMA is
    # set, tables live in that schema and introspection must look there.
    schema = _PG_SCHEMA if dialect == "postgresql" else None
    qualified_prefix = f"{schema}." if schema else ""

    for table, column, mysql_null in _AGENT_KEY_MIGRATIONS:
        try:
            # This is a fail-soft schema step like the three
            # reconcilers below, and it runs BEFORE all of them.
            # Unwrapped, a failed ALTER here aborts the caller's
            # transaction on postgres, the caller's own write is
            # lost, and the reconcilers that follow cannot even
            # open a savepoint -- so their fail-loud tamper alert
            # fires spuriously on top of it. Realistic triggers: a
            # dependent view on the column, or DDL denied to the
            # app role.
            with _failsoft_step(conn):
                # `has_table` first: on DuckDB, calling `get_columns` against
                # a missing table raises CatalogException AND poisons the
                # connection's transaction context, so every subsequent
                # statement on the same conn fails with TransactionException.
                # PG/MySQL silently return [], but the explicit gate keeps
                # the dialects consistent.
                if not insp.has_table(table, schema=schema):
                    continue
                cols = {c["name"]: c for c in reflect_columns(conn, table, schema)}
                existing = cols.get(column)
                if existing is None:
                    continue   # Column doesn't exist — skip.
                cur_len = getattr(existing.get("type"), "length", None)
                if cur_len is not None and cur_len >= AGENT_KEY_LEN:
                    continue   # Already wide enough.

                qualified = f"{qualified_prefix}{table}"
                if dialect == "postgresql":
                    conn.execute(text(
                        f"ALTER TABLE {qualified} "
                        f"ALTER COLUMN {column} TYPE VARCHAR({AGENT_KEY_LEN})"
                    ))
                    log.info("[KYA-INV] migrated %s.%s VARCHAR(%s) -> VARCHAR(%s)",
                             table, column, cur_len, AGENT_KEY_LEN)
                elif dialect == "mysql":
                    # ALGORITHM=INPLACE keeps the lock light when supported
                    # (VARCHAR widening past 255 still needs a table rebuild
                    # in some engines; we let MySQL fall back automatically
                    # by not pinning the algorithm).
                    alter = text(
                        f"ALTER TABLE {qualified} "
                        f"MODIFY {column} VARCHAR({AGENT_KEY_LEN}) {mysql_null}"
                    )
                    try:
                        conn.execute(alter)
                    except Exception as exc:
                        # errno 1071: the column sits in an index whose
                        # key would exceed 3072 bytes at this width. New
                        # installs avoid it via mysql_length prefixes,
                        # but a deployed one already has the unprefixed
                        # index, so re-create it with prefixes and retry.
                        # Without this the column silently stays narrow
                        # and DID principals keep being rejected.
                        if "1071" not in str(exc):
                            raise
                        _reprefix_mysql_indexes(conn, qualified, table, column, log)
                        conn.execute(alter)
                    log.info("[KYA-INV] migrated %s.%s VARCHAR(%s) -> VARCHAR(%s)",
                             table, column, cur_len, AGENT_KEY_LEN)
                elif dialect == "sqlite":
                    # SQLite does not enforce VARCHAR width — no-op.
                    pass
                elif dialect == "duckdb":
                    # DuckDB also does not enforce VARCHAR length (a
                    # VARCHAR(100) column accepts a 500-char string with
                    # no truncation), so there is nothing to widen. We
                    # explicitly skip rather than fall through to the
                    # generic ALTER branch because DuckDB rejects
                    # ALTER COLUMN TYPE on indexed columns ("Catalog
                    # Error: an index depends on it"), which poisons the
                    # connection's transaction context for every
                    # subsequent statement.
                    pass
                else:
                    try:
                        conn.execute(text(
                            f"ALTER TABLE {qualified} "
                            f"ALTER COLUMN {column} TYPE VARCHAR({AGENT_KEY_LEN})"
                        ))
                    except Exception as exc:
                        log.warning(
                            "[KYA-INV] could not widen %s.%s on dialect=%s: %s",
                            table, column, dialect, exc,
                        )
        except Exception as exc:
            # Log at ERROR so operators see a clear "migration didn't
            # take effect" signal — subsequent inserts of long DIDs will
            # then fail with truncation, and the error log explains why.
            log.error(
                "[KYA-INV] agent_key migration FAILED for %s.%s — long "
                "DID-shaped principals may be rejected on next insert: %s",
                table, column, exc,
            )


#: Dialects where the id Sequence needs to be wired up as a column
#: DEFAULT by hand. SQLite (rowid alias) and MySQL (AUTO_INCREMENT)
#: autoincrement natively and must be left alone.
_SEQUENCE_DIALECTS = ("postgresql", "duckdb")

# Dialects whose failed statement aborts the enclosing transaction, so
# every later statement fails too. A fail-soft schema step on these must
# run inside a SAVEPOINT or it poisons the caller's transaction.
# Measured, and the error CLASS decides it. On duckdb 1.4.x a failed
# SELECT, a failed ALTER and a failed inspector call (Binder/Catalog
# errors) all leave the transaction usable -- but a Constraint or
# Dependency error aborts it with "TransactionContext Error: Current
# transaction is aborted". Sampling only the first group is how this
# was previously mis-stated as postgres-only.
#
# It matters here: the signature backfill issues an UPDATE, and a
# constraint violation there aborts a duckdb transaction that has no
# SAVEPOINT grammar to recover with.
_ABORT_ON_ERROR_DIALECTS = ("postgresql", "duckdb")

# Dialects that accept SAVEPOINT *and* need one. DuckDB aborts on error
# but has no SAVEPOINT grammar, so its fail-soft steps are pre-flighted
# instead.
#
# MySQL is deliberately absent. It does not abort the transaction on a
# failed statement, so it never needed containment -- and its DDL
# implicitly commits, which destroys any open savepoint. Wrapping a
# reconciler there made RELEASE SAVEPOINT fail on the HAPPY path, so the
# fail-loud operator alert fired on every MySQL deployment forever. That
# channel is the tamper-detection signal; making it cry wolf is worse
# than the abort it was guarding against.
_SAVEPOINT_DIALECTS = ("postgresql", "sqlite")


_UNCONTAINABLE_FAILSOFT_WARNED: set = set()


def _warn_uncontainable_failsoft_once(dialect: str) -> None:
    if dialect in _UNCONTAINABLE_FAILSOFT_WARNED:
        return
    _UNCONTAINABLE_FAILSOFT_WARNED.add(dialect)
    logger.warning(
        "[KYA-INV] dialect=%s aborts its transaction on constraint and "
        "dependency errors but has no SAVEPOINT; a fail-soft schema step "
        "that hits one will take the caller's write with it",
        dialect,
    )


@contextmanager
def _failsoft_step(conn):
    """Confine a fail-soft schema step to its own SAVEPOINT.

    Without this, a probe or ALTER that fails on PostgreSQL leaves the
    caller's transaction aborted and every subsequent statement --
    including the caller's own writes -- fails too.
    """
    dialect = conn.dialect.name
    if dialect in _SAVEPOINT_DIALECTS:
        with conn.begin_nested():
            yield
        return
    if dialect in _ABORT_ON_ERROR_DIALECTS:
        # Aborts on error but offers no SAVEPOINT to contain it. The
        # step still runs -- refusing would be worse -- but the gap is
        # named once per process rather than left silent, so a lost
        # caller write is diagnosable.
        _warn_uncontainable_failsoft_once(dialect)
    yield


def _duckdb_has_dependents(conn, table: str) -> bool:
    """True when DuckDB would reject ALTER COLUMN on ``table``.

    DuckDB refuses to alter a table that has dependent entries (an index
    counts), and the rejection aborts the transaction with no SAVEPOINT
    to recover from. Pre-flight instead of catching.
    """
    from sqlalchemy import text as _text
    try:
        n = conn.execute(_text(
            "SELECT count(*) FROM duckdb_indexes() WHERE table_name = :t"
        ), {"t": table}).scalar()
        return bool(n)
    except Exception:  # noqa: BLE001
        return True  # Cannot prove it is safe -- do not risk the abort.


def _reconcile_invocations_id_default(conn) -> None:
    """Make ``kya_invocations.id`` server-assignable on sequence dialects.

    Idempotent, and covers both cases in one path: a fresh ``create_all``
    (which emits ``id BIGINT NOT NULL`` with no default) and a database
    created by any earlier version.

    Without this, only the ORM can insert -- it pre-fetches nextval and
    supplies id itself. Everything else fails on NOT NULL, which makes
    the table unwritable from psql, bulk loaders, other services, and
    migrations, while looking perfectly healthy from the application.

    The sequence is advanced to ``max(id)`` before the DEFAULT is
    attached. On a database whose rows were written with client-side
    nextval the sequence can trail the data, and handing out a colliding
    id on the first server-side insert would be a worse failure than the
    one being fixed. ``OWNED BY`` ties the sequence's lifetime to the
    column so a later DROP does not strand it.

    Fails soft: this runs on the boot path, and a database that cannot
    be reconciled must still serve ORM traffic exactly as before.
    """
    import logging as _logging

    from sqlalchemy import inspect as _inspect
    from sqlalchemy import text as _text

    from ._portable import reflect_columns

    log = _logging.getLogger(__name__)
    try:
        dialect = conn.engine.dialect.name
        if dialect not in _SEQUENCE_DIALECTS:
            return
        insp = _inspect(conn)
    except Exception as exc:  # noqa: BLE001
        log.warning("[KYA-INV] id-default introspection failed: %s", exc)
        return

    schema = _PG_SCHEMA if dialect == "postgresql" else None
    prefix = f"{schema}." if schema else ""
    table = "kya_invocations"
    seq = f"{prefix}kya_invocations_id_seq"

    try:
        with _failsoft_step(conn):
            if not insp.has_table(table, schema=schema):
                return
            cols = {c["name"]: c for c in reflect_columns(conn, table, schema)}
            col = cols.get("id")
            if col is None:
                return
            if col.get("default") is not None:
                return  # already reconciled
    except Exception as exc:  # noqa: BLE001
        log.warning("[KYA-INV] id-default column probe failed: %s", exc)
        return

    if dialect == "duckdb" and _duckdb_has_dependents(conn, table):
        # DuckDB rejects ALTER COLUMN while an index depends on the
        # table, and the rejection aborts the transaction with no
        # SAVEPOINT to recover from. ORM writes supply id themselves.
        log.info(
            "[KYA-INV] skipping id DEFAULT on duckdb: %s has dependent "
            "indexes -- ORM writes are unaffected", table,
        )
        return

    try:
        with _failsoft_step(conn):
            # Advance past existing rows before the DEFAULT goes live.
            current = conn.execute(
                _text(f"SELECT COALESCE(MAX(id), 0) FROM {prefix}{table}")
            ).scalar() or 0
            if dialect == "duckdb":
                # DuckDB has no setval(): a sequence can only be placed
                # by creating it. Nothing uses it until the DEFAULT below
                # is attached (this column has none yet), so recreating
                # it at max(id)+1 cannot disturb a consumer.
                conn.execute(_text(f"DROP SEQUENCE IF EXISTS {seq}"))
                conn.execute(_text(
                    f"CREATE SEQUENCE {seq} START {int(current) + 1}"
                ))
            else:
                conn.execute(_text(f"CREATE SEQUENCE IF NOT EXISTS {seq}"))
            if dialect == "postgresql":
                conn.execute(
                    _text("SELECT setval(:s, :v, true)"),
                    {"s": seq, "v": int(current) + 1},
                )
                conn.execute(_text(
                    f"ALTER TABLE {prefix}{table} "
                    f"ALTER COLUMN id SET DEFAULT nextval('{seq}')"
                ))
                conn.execute(_text(
                    f"ALTER SEQUENCE {seq} OWNED BY {prefix}{table}.id"
                ))
            else:  # duckdb
                conn.execute(_text(
                    f"ALTER TABLE {table} "
                    f"ALTER COLUMN id SET DEFAULT nextval('{seq}')"
                ))
        log.info(
            "[KYA-INV] kya_invocations.id is now server-assignable "
            "(dialect=%s, sequence advanced past id=%s)", dialect, current,
        )
    except Exception as exc:  # noqa: BLE001
        log.warning(
            "[KYA-INV] could not attach id DEFAULT on %s: %s -- ORM writes "
            "are unaffected, but inserts that omit id will keep failing",
            dialect, exc,
        )


def _reconcile_evidence_row_count_column(conn) -> None:
    """Idempotently add the ``evidence_row_count`` column to
    ``kya_invocations`` on pre-existing databases.

    The column is a tamper-detection anchor incremented by
    ``kya.evidence.record_evidence``. On a fresh install, ``create_all``
    creates it. On an upgraded install whose ``kya_invocations`` was
    created before this column existed, ``create_all`` is a no-op for
    columns — we probe the live schema and ALTER when missing. Nullable
    with no default so the ALTER is safe on any dialect and existing
    rows fall through to the legacy verify semantics.
    """
    import logging as _logging

    from sqlalchemy import inspect as _inspect

    from ._portable import reflect_columns
    log = _logging.getLogger(__name__)
    try:
        dialect = conn.engine.dialect.name
        insp = _inspect(conn)
    except Exception as exc:
        log.warning("[KYA-INV] evidence_row_count introspection failed: %s", exc)
        return

    schema = _PG_SCHEMA if dialect == "postgresql" else None
    qualified_prefix = f"{schema}." if schema else ""
    table = "kya_invocations"
    column = "evidence_row_count"

    try:
        with _failsoft_step(conn):
            if not insp.has_table(table, schema=schema):
                return
            cols = {c["name"] for c in reflect_columns(conn, table, schema)}
            if column in cols:
                return  # Already present — no-op.

            qualified = f"{qualified_prefix}{table}"
            # Every supported dialect accepts an additive nullable INTEGER
            # column with ``ADD COLUMN`` — no type coercion, no default,
            # no lock-heavy rewrite. The MySQL grammar wants no NULL clause
            # (nullable is the default).
            if dialect == "postgresql":
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} INTEGER"
                ))
            elif dialect == "mysql":
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} INTEGER NULL"
                ))
            elif dialect in ("sqlite", "duckdb"):
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} INTEGER"
                ))
            else:
                try:
                    conn.execute(text(
                        f"ALTER TABLE {qualified} ADD COLUMN {column} INTEGER"
                    ))
                except Exception as exc:
                    log.warning(
                        "[KYA-INV] could not add %s.%s on dialect=%s: %s",
                        table, column, dialect, exc,
                    )
                    return
            log.info(
                "[KYA-INV] added %s.%s tamper-anchor column on dialect=%s",
                table, column, dialect,
            )
    except Exception as exc:
        # Fail-soft: if the ALTER can't be issued the write path
        # gracefully degrades — record_evidence's UPDATE will raise
        # and get swallowed, verify_chain will see NULL and fall back
        # to legacy semantics. Log at ERROR so operators know the
        # anchor isn't active yet.
        log.error(
            "[KYA-INV] evidence_row_count reconcile FAILED for %s.%s — "
            "chain-wipe / tail-truncation detection degraded to legacy "
            "hash-walk only: %s",
            table, column, exc,
        )


def _reconcile_evidence_row_count_signature_column(conn) -> None:
    """Idempotently add the ``evidence_row_count_signature`` column to
    ``kya_invocations`` on pre-existing databases.

    The column carries an HMAC signature over the row-count anchor so
    an attacker who both deletes evidence rows AND rewrites
    ``evidence_row_count`` to match still cannot forge a signature
    without the signing key. On a fresh install, ``create_all`` creates
    it. On an upgraded install whose ``kya_invocations`` was created
    before this column existed, ``create_all`` is a no-op for columns —
    we probe the live schema and ALTER when missing. Nullable + no
    default so the ALTER is safe on any dialect and pre-signature rows
    fall through to the row-count-only anchor semantics.
    """
    import logging as _logging

    from sqlalchemy import inspect as _inspect

    from ._portable import reflect_columns
    log = _logging.getLogger(__name__)
    try:
        dialect = conn.engine.dialect.name
        insp = _inspect(conn)
    except Exception as exc:
        log.warning(
            "[KYA-INV] evidence_row_count_signature introspection failed: %s",
            exc,
        )
        return

    schema = _PG_SCHEMA if dialect == "postgresql" else None
    qualified_prefix = f"{schema}." if schema else ""
    table = "kya_invocations"
    column = "evidence_row_count_signature"
    qualified = f"{qualified_prefix}{table}"
    added = False

    try:
        with _failsoft_step(conn):
            if not insp.has_table(table, schema=schema):
                return
            cols = {c["name"] for c in reflect_columns(conn, table, schema)}
            if column in cols:
                # CRITICAL: return early. Backfill MUST run only on the
                # fresh-ALTER path — running it on every ensure_*_tables
                # call would silently re-heal an attacker's nulled
                # signature on the next read (verify_chain calls
                # init_evidence_table which calls this reconciler if wired
                # through init_storage). Post-migration all writes populate
                # sig fresh, so any legitimate null-sig row means either
                # (a) the row is pre-migration and needs backfill (this
                # path caught at fresh-ALTER above), or (b) it was nulled
                # by an attacker (must fail-closed at verify time).
                return
            # Every supported dialect accepts an additive nullable TEXT
            # column with ``ADD COLUMN`` — no type coercion, no default,
            # no lock-heavy rewrite. The MySQL grammar wants no NULL clause
            # (nullable is the default). SQLite/DuckDB treat TEXT as an
            # unbounded string type; MySQL/Postgres accept TEXT directly.
            if dialect == "postgresql":
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} TEXT"
                ))
            elif dialect == "mysql":
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} TEXT NULL"
                ))
            elif dialect in ("sqlite", "duckdb"):
                conn.execute(text(
                    f"ALTER TABLE {qualified} ADD COLUMN {column} TEXT"
                ))
            else:
                try:
                    conn.execute(text(
                        f"ALTER TABLE {qualified} ADD COLUMN {column} TEXT"
                    ))
                except Exception as exc:
                    log.warning(
                        "[KYA-INV] could not add %s.%s on dialect=%s: %s",
                        table, column, dialect, exc,
                    )
                    return
            log.info(
                "[KYA-INV] added %s.%s counter-signature column on dialect=%s",
                table, column, dialect,
            )
            added = True
        # The backfill gets its OWN savepoint, opened after the ALTER's
        # has been released.
        #
        # Sharing one savepoint means a backfill failure rolls the ALTER
        # back with it -- verified on postgres: the column is absent
        # after the rollback. The next boot then re-ALTERs and re-runs
        # the backfill with more rows present, which is exactly the
        # re-heal the note above forbids: it would restore a signature
        # an attacker had nulled. Separate savepoints keep a successful
        # ALTER durable and confine a backfill failure to itself.
        if added:
            with _failsoft_step(conn):
                _backfill_evidence_row_count_signature(conn, qualified)
    except Exception as exc:
        # Fail-loud: if the ALTER can't be issued the counter-forgery
        # guard is inactive. verify_chain fails-closed on missing
        # signatures under Option A semantics, so a degraded reconciler
        # surfaces immediately at the first verify. Log at ERROR so
        # operators can diagnose from logs before customers see verify
        # failures.
        log.error(
            "[KYA-INV] evidence_row_count_signature reconcile FAILED for "
            "%s.%s — verify_chain will fail-closed on missing signatures: %s",
            table, column, exc,
        )


def _backfill_evidence_row_count_signature(conn, qualified_table: str) -> None:
    """Backfill counter signatures for pre-existing 0.5.2 rows.

    After adding the ``evidence_row_count_signature`` column, walk every
    ``kya_invocations`` row where the count is populated but the
    signature is NULL and compute a signature for it. Post-backfill,
    a NULL signature on any row with a non-NULL count is unambiguous
    evidence of tampering (attacker nulled the column) rather than a
    legacy row awaiting migration.

    Lazily imports ``_get_signing_key`` + ``_counter_signature`` to
    avoid a circular import on module load.
    """
    import logging as _logging

    from kya.evidence import _counter_signature, _get_signing_key
    log = _logging.getLogger(__name__)
    try:
        key, _ = _get_signing_key()
        rows = conn.execute(text(
            f"SELECT tenant_id, id, evidence_row_count "
            f"FROM {qualified_table} "
            f"WHERE evidence_row_count IS NOT NULL "
            f"  AND evidence_row_count_signature IS NULL"
        )).fetchall()
        backfilled = 0
        for tenant_id, invocation_id, count in rows:
            sig = _counter_signature(
                key, str(tenant_id), int(invocation_id), int(count),
            )
            conn.execute(text(
                f"UPDATE {qualified_table} "
                f"SET evidence_row_count_signature = :s "
                f"WHERE tenant_id = :t AND id = :i"
            ), {"s": sig, "t": tenant_id, "i": invocation_id})
            backfilled += 1
        if backfilled:
            log.info(
                "[KYA-INV] backfilled counter signatures on %d "
                "pre-existing rows",
                backfilled,
            )
    except Exception as exc:
        log.error(
            "[KYA-INV] counter-signature backfill FAILED — verify_chain "
            "will fail-closed on unbackfilled rows: %s", exc,
        )


def record_invocation(
    db,
    tenant_id: str,
    agent_key: str,
    principal_kind: str | None = None,
    principal_id: str | None = None,
    mode: str = "observed",
    outcome: str = "success",
    duration_ms: int | None = None,
    parent_invocation_id: int | None = None,
    correlation_id: str | None = None,
    occurred_at: datetime | None = None,
    started_at: datetime | None = None,
    ended_at: datetime | None = None,
) -> int:
    """Record one invocation row. Returns the new invocation id.

    Event-time semantics:
        `occurred_at`  — when the invocation actually happened in the agent's
                         clock. If you have it (OTel span start, runtime
                         hook), supply it. Defaults to UTC now (record time).
        `ingested_at`  — always server-side `now()` at INSERT.
        `started_at` / `ended_at` — optional fine-grained runtime timestamps
                         (e.g., for long-running calls where you want both
                         the configured start AND the agent-reported start).

    Multi-agent parallel pattern:
        correlation_id = same UUID across all agents in one request tree
        parent_invocation_id = the agent that delegated to this one

    For long-running calls, write `outcome="in_progress"` first then UPDATE.
    """
    if mode not in VALID_MODES:
        logger.debug("[KYA-INV] unknown mode=%s -> 'observed'", mode)
        mode = "observed"
    if outcome not in VALID_OUTCOMES:
        # Was silent-coerce to "success". That cascaded into downstream
        # consumers deriving verdict="allow" for every failure AND
        # ticking principal trust upward on every failure. Fail-loud so
        # callers (SDKs, bridges) surface the bug immediately.
        raise ValueError(
            f"invalid outcome: {outcome!r} - must be one of "
            f"{sorted(VALID_OUTCOMES)}"
        )

    # Rate limit on KYA's write primitive. Off-by-default;
    # operators opt in via KYA_RATE_LIMIT_DEFAULT_RPS or per-primitive
    # env. Soft mode: blocks up to 5s waiting for token, then proceeds.
    # Threads principal info through so security events on denial
    # get attribution + persistence to kya_principal_trust.
    try:
        from .rate_limit import maybe_rate_limit
        maybe_rate_limit(
            tenant_id, "record_invocation",
            principal_kind=principal_kind,
            principal_id=principal_id, db=db)
    except Exception as exc:
        logger.debug("[KYA-INV] rate-limit check raised: %s", exc)

    _require_sqlalchemy()
    ensure_invocations_table(db)

    if occurred_at is None:
        occurred_at = datetime.now(timezone.utc)

    # If the caller supplied ended_at but not duration_ms, derive duration.
    if duration_ms is None and started_at and ended_at:
        duration_ms = int((ended_at - started_at).total_seconds() * 1000)

    # If outcome is terminal and ended_at not provided, default to occurred_at
    # for legacy callers (matches the prior `now()` semantics).
    effective_ended_at = ended_at
    if outcome != "in_progress" and effective_ended_at is None:
        effective_ended_at = occurred_at

    row = Invocation(
        tenant_id=tenant_id,
        agent_key=agent_key,
        principal_kind=principal_kind,
        principal_id=principal_id,
        mode=mode,
        outcome=outcome,
        duration_ms=duration_ms,
        parent_invocation_id=parent_invocation_id,
        correlation_id=correlation_id,
        occurred_at=occurred_at,
        started_at=started_at,
        ended_at=effective_ended_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    sub_invocation_id = int(row.id)

    # Delegation-policy enforcement — only fires when the immediate
    # caller is an agent (principal_kind=="agent"); otherwise no parent
    # capabilities exist to compare against. Fail-soft on every
    # internal path EXCEPT "block" mode + genuine violation, which
    # propagates DelegationPolicyError after persisting the audit row.
    if principal_kind == "agent" and principal_id:
        try:
            from .delegation_policy import (
                DelegationPolicyError,
                enforce_delegation_policy,
            )
            # Don't pass mode= — let enforce_delegation_policy resolve
            # per-violation through the overrides table.
            # Caller can still inject `mode=` via the
            # enforce_delegation_policy direct API for tests / explicit
            # overrides, but the record_invocation path picks up
            # tenant-level overrides automatically.
            violations = enforce_delegation_policy(
                db,
                tenant_id=tenant_id,
                sub_invocation_id=sub_invocation_id,
                parent_invocation_id=parent_invocation_id,
                parent_agent_key=principal_id,
                sub_agent_key=agent_key,
            )
        except DelegationPolicyError:
            # Mark the invocation as blocked so the audit row reflects
            # the rejected attempt, then re-raise so the caller can
            # short-circuit the actual delegation.
            try:
                row.outcome = "blocked"
                db.commit()
            except Exception:
                try: db.rollback()
                except Exception: pass
            raise
        except Exception as exc:
            logger.debug(
                "[KYA-INV] delegation policy check raised non-policy "
                "exception (ignored): %s", exc)

    try:
        from . import _emit, telemetry
        telemetry.record_event("record_invocation", kind=outcome)
        if _emit.is_enabled():
            _emit.emit(
                "kya_invocations",
                _emit.safe_row({
                    "id": sub_invocation_id,
                    "tenant_id": tenant_id,
                    "agent_key": agent_key,
                    "principal_kind": principal_kind,
                    "principal_id": principal_id,
                    "mode": mode,
                    "outcome": outcome,
                    "duration_ms": duration_ms,
                    "parent_invocation_id": parent_invocation_id,
                    "correlation_id": correlation_id,
                    "occurred_at": occurred_at,
                    "started_at": started_at,
                    "ended_at": effective_ended_at,
                }),
            )
    except Exception:
        pass
    return sub_invocation_id


def _row_to_dict(row: Invocation) -> dict[str, Any]:
    return {
        "id": int(row.id),
        "agent_key": row.agent_key,
        "principal_kind": row.principal_kind,
        "principal_id": row.principal_id,
        "mode": row.mode,
        "outcome": row.outcome,
        "duration_ms": int(row.duration_ms) if row.duration_ms is not None else None,
        "parent_invocation_id": (
            int(row.parent_invocation_id) if row.parent_invocation_id is not None else None
        ),
        "correlation_id": str(row.correlation_id) if row.correlation_id else None,
        "occurred_at": _to_iso(row.occurred_at),
        "ingested_at": _to_iso(row.ingested_at),
        "started_at": _to_iso(row.started_at),
        "ended_at": _to_iso(row.ended_at),
        "ingest_lag_ms": _ingest_lag_ms(row.occurred_at, row.ingested_at),
    }


def list_invocations(
    db,
    tenant_id: str,
    agent_key: str | None = None,
    principal_id: str | None = None,
    correlation_id: str | None = None,
    since_ts: datetime | None = None,
    until_ts: datetime | None = None,
    limit: int = 100,
) -> list[dict]:
    """Most-recent first (by occurred_at). Filterable by any of agent_key /
    principal_id / correlation_id / time window.

    Time window is half-open: ``since_ts <= occurred_at < until_ts``.
    Both bounds optional. When set, rows outside the window are
    excluded server-side so callers can build deterministic
    time-bounded packs without post-fetch filtering."""
    _require_sqlalchemy()
    ensure_invocations_table(db)

    stmt = select(Invocation).where(Invocation.tenant_id == tenant_id)
    if agent_key:
        stmt = stmt.where(Invocation.agent_key == agent_key)
    if principal_id:
        stmt = stmt.where(Invocation.principal_id == principal_id)
    if correlation_id:
        stmt = stmt.where(Invocation.correlation_id == correlation_id)
    if since_ts is not None:
        stmt = stmt.where(Invocation.occurred_at >= since_ts)
    if until_ts is not None:
        stmt = stmt.where(Invocation.occurred_at < until_ts)
    stmt = stmt.order_by(Invocation.occurred_at.desc()).limit(limit)

    return [_row_to_dict(row) for row in db.execute(stmt).scalars().all()]


def mode_distribution(db, tenant_id: str, agent_key: str, window_days: int = 7) -> dict:
    """Return the observed distribution of `mode` for an agent over the
    last N days (window applied to `occurred_at`, the event clock — NOT
    `ingested_at`, which would bias against backfills/replays).
    """
    _require_sqlalchemy()
    ensure_invocations_table(db)
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)

    stmt = (
        select(Invocation.mode, func.count(Invocation.id))
        .where(Invocation.tenant_id == tenant_id)
        .where(Invocation.agent_key == agent_key)
        .where(Invocation.occurred_at >= cutoff)
        .group_by(Invocation.mode)
    )
    rows = db.execute(stmt).all()
    total = sum(int(r[1]) for r in rows)
    return {
        "window_days": window_days,
        "total": total,
        "by_mode": {r[0]: int(r[1]) for r in rows},
        "percentages": {r[0]: round(int(r[1]) / total, 3) if total else 0 for r in rows},
    }


def finalize_invocation_outcome(
    db,
    *,
    invocation_id: int,
    outcome: str,
    tenant_id: str | None = None,
) -> bool:
    """Transition a non-terminal invocation to a terminal ``outcome``.

    The vocabulary above promises that ``pending`` and ``in_progress``
    are "updated to a terminal outcome after the decision". Nothing
    implemented that promise, so every caller that reserved an id —
    notably ``kya_gateway.server._record_invocation_pre_policy``, which
    runs on EVERY gateway request — left a row that stayed
    non-terminal forever. The audit surface then reports every request
    as unfinished, and no consumer can distinguish "still running"
    from "nobody ever closed it".

    Only transitions FROM a non-terminal state. A terminal row is
    never rewritten, so a duplicate or late finalise cannot overwrite
    a recorded disposition — the UPDATE is the concurrency guard, not
    a read-then-write in Python.

    Parameters
    ----------
    invocation_id:
        The id returned when the row was reserved.
    outcome:
        Must be in :data:`kya.canonicals.TERMINAL_OUTCOMES`. Passing a
        non-terminal value is a programming error and raises, because
        "finalising" to ``pending`` would silently do nothing.
    tenant_id:
        Optional but recommended. When given it is added to the WHERE
        clause, so a wrong id cannot close another tenant's row.

    Returns
    -------
    bool
        True when a row transitioned. False means there was nothing to
        do: unknown id, wrong tenant, or already terminal. Callers that
        treat False as an error will be wrong — a retried request
        legitimately finds the row already closed.
    """
    _require_sqlalchemy()
    if outcome not in TERMINAL_OUTCOMES:
        raise ValueError(
            f"outcome must be terminal, got {outcome!r}; valid: "
            f"{sorted(TERMINAL_OUTCOMES)}"
        )
    if invocation_id is None:
        return False
    from sqlalchemy import update as _sa_update

    stmt = (
        _sa_update(Invocation)
        .where(Invocation.id == invocation_id)
        # The transition guard: only non-terminal rows move.
        .where(Invocation.outcome.in_(tuple(NON_TERMINAL_OUTCOMES)))
        .values(outcome=outcome)
    )
    if tenant_id is not None:
        stmt = stmt.where(Invocation.tenant_id == tenant_id)
    result = db.execute(stmt)
    return bool(getattr(result, "rowcount", 0))


def active_parallel_invocations(db, tenant_id: str) -> list[dict]:
    """Return invocations currently `in_progress` for the tenant — the
    forensic snapshot of "what's running RIGHT NOW across all agents."
    """
    _require_sqlalchemy()
    ensure_invocations_table(db)
    stmt = (
        select(Invocation)
        .where(Invocation.tenant_id == tenant_id)
        .where(Invocation.outcome == "in_progress")
        .order_by(Invocation.occurred_at.asc())
    )
    return [_row_to_dict(row) for row in db.execute(stmt).scalars().all()]


def ingest_lag_stats(
    db, tenant_id: str, agent_key: str | None = None, window_days: int = 7
) -> dict:
    """Return ingest-lag distribution over the recent window. The lag is
    `ingested_at - occurred_at` in milliseconds. Surfaces pipeline health
    + (combined with OTel span correlation) potential tampering.

    Returns:
        {
            "samples": N,
            "p50_ms": int, "p95_ms": int, "p99_ms": int,
            "max_ms": int,
        }
    """
    _require_sqlalchemy()
    ensure_invocations_table(db)
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)

    stmt = select(Invocation.occurred_at, Invocation.ingested_at).where(
        Invocation.tenant_id == tenant_id
    )
    if agent_key:
        stmt = stmt.where(Invocation.agent_key == agent_key)
    stmt = stmt.where(Invocation.occurred_at >= cutoff)

    lags_ms: list[int] = []
    for occ, ing in db.execute(stmt).all():
        lag = _ingest_lag_ms(occ, ing)
        if lag is not None:
            lags_ms.append(lag)

    if not lags_ms:
        return {"samples": 0, "p50_ms": 0, "p95_ms": 0, "p99_ms": 0, "max_ms": 0}

    lags_ms.sort()
    n = len(lags_ms)

    def _percentile(p):
        idx = max(0, min(n - 1, int(round(p * (n - 1)))))
        return int(lags_ms[idx])

    return {
        "samples": n,
        "p50_ms": _percentile(0.50),
        "p95_ms": _percentile(0.95),
        "p99_ms": _percentile(0.99),
        "max_ms": int(lags_ms[-1]),
    }


def new_correlation_id() -> str:
    """Generate a fresh correlation id for a new request tree."""
    return str(uuid.uuid4())


def _to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _ingest_lag_ms(occurred_at: datetime | None, ingested_at: datetime | None) -> int | None:
    if occurred_at is None or ingested_at is None:
        return None
    # Normalize both to tz-aware for the subtraction
    occ = occurred_at if occurred_at.tzinfo else occurred_at.replace(tzinfo=timezone.utc)
    ing = ingested_at if ingested_at.tzinfo else ingested_at.replace(tzinfo=timezone.utc)
    return int((ing - occ).total_seconds() * 1000)
