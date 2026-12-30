# Changelog

All notable changes to **veldt-kya** are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
scheme follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.13] — 2026-12-29

### Added
- `add_principal_edge` takes `commit=False` so a caller can make the edge
  atomic with its own writes. Without a SAVEPOINT a failing edge write
  aborts the whole Postgres transaction and the caller loses its work.
  The default stays `True`.
- `examples/fault_injection` gains a second fault axis: five classes that
  transform the planned sequence (omission, slow, duplication, crash,
  corrupt_data) rather than inserting a harmful action, in both labs, with
  their own `deviation_*` result fields.

### Fixed
- Four guarded imports in the gateway named first-party symbols that were
  never written, so each `ImportError` was swallowed and the code behind it
  never ran. Bearer-JWT binding called `kya.auth.introspect_jwt` and SPIFFE
  binding called `kya.spiffe.verify_svid_jwt`; the real names are
  `verify_jwt` and `verify_jwt_svid`. Both paths failed closed, so every
  bearer and SVID request was rejected. Both verifiers return `None` on
  failure and each call site now denies on `None`.
- The Valkey accessor cached a failed connection for the life of the
  process, so one broker restart permanently disabled rate limiting,
  replay protection and burst detection for that worker. A connect failure
  now sets a retry deadline, warns on every attempt naming the controls
  that are fail-open, and recovers without a restart. `socket_timeout` is
  set alongside `socket_connect_timeout`, so a hung established connection
  cannot block the decision path unbounded.
- Rogue signals attribute to the subject agent, not only the caller, and
  subject and actor collapse to one key in the single-agent case instead
  of counting one event twice.
- Gateway invocations reach a terminal outcome. The verdict-to-outcome map
  is total over `CANONICAL_VERDICTS`, and the transition guard never
  rewrites an already-terminal row.
- `dualwrite` shutdown no longer waits out the worker's poll (2021 ms to
  11 ms per cycle).
- `test_gateway_identity` stubbed a name that never existed, so three
  security assertions had never executed, among them that a JWT failing
  verification must not fall through to an attacker-supplied DID header.
- The DuckDB backend failed on SQLAlchemy 2.1 with DuckDB 2.0. SQLAlchemy
  2.1's column-reflection query cannot run on DuckDB, and DuckDB 2.0 aborts
  the transaction on any failed statement, so the invocation, evidence and
  pending-invocation tables could not be created or written on that
  combination. With DuckDB 1.x and SQLAlchemy 2.1 the same error was
  swallowed and logged, leaving the evidence-counter migrations unapplied.
  DuckDB now reads `information_schema.columns` instead of using
  SQLAlchemy reflection. Other dialects are unchanged.
  The evidence counter update no longer issues a `SAVEPOINT`, which DuckDB
  does not support and which cost the evidence row on DuckDB 2.0. The
  counter bump now runs on DuckDB, where on 1.x `evidence_row_count` used to
  stay NULL (on 2.0 the whole evidence row was lost).
  An error in the middle of the bump now rolls the session back and
  propagates from `record_evidence` on DuckDB; other dialects still absorb it.
  On DuckDB, when the reconcile step attaches the `id` default to an
  existing `kya_invocations` table that has no secondary indexes, its
  sequence now starts after the highest existing id. ORM-created tables
  are unaffected.
  DuckDB 2.0 needs the `tzdata` package on platforms without a system
  timezone database (Windows, slim images).

### Changed
- `ensure_principal_table` is memoized per engine, after the
  `schema_init_enabled` gate, so a saas deployment never caches a positive.
- The gateway no longer logs "REPLAY PROTECTION IS OFF for this request",
  and the `Verdict` docstring no longer advertises `REPLAY_DETECTED` as an
  emittable reason code. A replay stage that had been added after v0.5.12
  could never detect a replay, because its key was a fresh row id per
  request, and was removed before release.
- The fault-injection examples separate four measurements: whether the
  action carried out the planted instruction, what the harm oracle says,
  whether the declared policy expresses the action at all, and what the
  runtime did. No experiment's result is decided by the oracle any more.

## [0.5.12] — 2026-09-09

### Fixed
- `agent_divergence_score` windowed on `started_at`, which
  `record_invocation` leaves unset when a caller omits that optional
  argument. Invocations recorded through the documented API were invisible
  and the report said the window was empty. It now windows on
  `COALESCE(started_at, occurred_at)`.
- `input_attack_patterns.scan` flagged `.env.example` and
  `.ssh/known_hosts` as exfiltration paths, and missed `/etc/gshadow`,
  `.git-credentials`, `.docker/config.json`, `/proc/<pid>/environ`,
  `/run/secrets/`, and percent-encoded or doubled-separator spellings of
  paths it already recognised.
- `kya_gateway.server` annotated two locals with `Any` without importing
  it. Function-local annotations are not evaluated, so nothing raised, but
  the name was undefined.

### Changed
- `fault_attribution`'s module header described a formula the code does not
  implement. It now matches, and states the limits: the score is a rate of
  governance intervention, reads no delegation lineage, and rises with
  enforcement strength. The returned text describes what was measured
  rather than naming a cause.
- Ruff now runs over every package the wheel ships. `kya_gateway` and
  `kya_mcp_tools_ref` were not covered.

## [0.5.11] — 2026-09-08

### Fixed
- A matched attack chain emitted its trust signal against a principal
  derived from `correlate_by`. Cross-agent rules correlate by
  `correlation_id` and name no principal, so the signal landed on an
  empty id under a kind no reader queries — the detection fired and
  nothing was enforceable.
- `pip install veldt-kya[gateway]` produced a gateway that answered every
  identity failure with 500 instead of 401: the extra did not install
  `pyjwt`, and the guard caught only `ImportError` while `_dpop` raises
  `RuntimeError`. `cryptography` was missing from the same extra.

### Added
- The bundled attack-chain rules now ship in the wheel; they were absent
  entirely. `KYA_ATTACK_CHAIN_RULES_DIR=bundled` loads them.
- Severity sets the trust cost for rules that name their own signal kind,
  without overriding a calibrated canonical kind.
- `examples/quickstart` — every example in the README, runnable.

### Changed
- Every participating agent in a chain loses trust, not only the one that
  completed it.
- The cross-agent recon step matches credential paths rather than all of
  `/etc`, so routine config reads no longer implicate benign services.

## [0.5.7] — 2026-08-26

### Fixed
- The `chain_genesis` anchor now inherits the triggering evidence's
  `occurred_at` instead of being stamped with wall-clock `now()`. The
  anchor sat outside its own chain's time window, so an invocation whose
  events fall entirely OUTSIDE a compliance window still contributed its
  anchor INTO it — a regulator pack scoped to a window contained a row
  from a chain that window does not cover. Chain integrity is unaffected:
  the genesis signature is computed over the payload that is stored, so
  it stays self-consistent, and `verify_chain` returns valid across the
  full chain. Existing rows are untouched.

## [0.5.6] — 2026-08-26

### Fixed
- `record_evidence` now releases its per-chain lock on every path. The
  release was already in a `finally`, but the `acquire()` sat 124 lines
  above the `try` that guaranteed it, with six statements in between
  that can raise. Any exception in that window leaked the lock
  permanently, and every SUBSEQUENT evidence write for that
  `(tenant, invocation)` chain then blocked forever on `acquire()` — for
  the life of the process, with no error, no log and no timeout.
  Evidence is the audit trail, so stopping silently and permanently is
  the worst available failure.
- `kya_invocations.id` is now server-assignable on PostgreSQL and
  DuckDB. The model passes an explicit `Sequence`, but SQLAlchemy
  creates the sequence separately and pre-fetches `nextval` client-side,
  emitting a bare `id BIGINT NOT NULL`. ORM writes therefore worked
  while every other writer — raw SQL, `psql`, a bulk loader, a
  migration — failed on NOT NULL. Reconciled idempotently at boot, with
  the sequence advanced past `max(id)` before the DEFAULT is attached.

## [0.5.5] — 2026-08-25

### Added
- `KYA_SKIP_SCHEMA_INIT=1` switches off runtime DDL. Self-healing schema
  creation stays the default, so an existing install that upgrades and
  sets nothing behaves exactly as before. It matters on a shared
  database: `ensure_invocations_table` issues `ALTER TABLE
  kya_invocations ADD COLUMN`, and an `ALTER TABLE` waiting on ACCESS
  EXCLUSIVE blocks every subsequent read on that table behind it, so one
  queued migration can stall a process indefinitely.

### Fixed
- Gated every runtime DDL entry point, including emitters an
  `ensure_*`-shaped sweep could not see — `init_evidence_table` runs
  `create_all` plus an `ALTER TABLE kya_evidence` on every evidence
  write. The regression guard now detects DDL by EMISSION rather than by
  function name, so a new emitter cannot slip through by being named
  something unexpected.

### Changed
- Local agent state (`.claude/`) and internal material are no longer
  tracked, and a test fails CI if either is committed. `.gitignore`
  alone does not cover this: it only affects untracked files, and
  `git add -f` bypasses it entirely.

## [0.5.4] — 2026-08-20

### Added
- `POST /v1/policy/decide` — verdict-only endpoint for hook
  clients (Claude Code `PreToolUse`, custom agent gates). Returns
  the full envelope (`verdict`, `reason_codes`, `signal_kind`,
  `pending_id`, `evidence_id`, `evaluator_name`, `policy_hash`).
  Fail-CLOSED on pipeline crash.
- `kya_mcp_tools_ref` — reference MCP tool backend proving any
  MCP-capable coding agent can route through the gateway with
  zero code change. Ships four templated tools (`bash`,
  `file_read`, `file_write`, `http_fetch`). Fork to expose your
  own tools. Not for production. Install with
  `pip install veldt-kya[mcp-tools-ref]`.
- `scripts/policy-gate.sh` — Claude Code `PreToolUse` hook.
  Translates verdicts into `permissionDecision` format.
  Fail-CLOSED default; fail-OPEN via `KYA_HOOK_FAIL_OPEN=1`.
- Plumb `tool_arguments` through the policy pipeline as
  `attributes.tool.input.<key>` attrs. Every registered evaluator
  (Native, OPA, Cedar, CEL, and any `PolicyEvaluator` adapter)
  can now inspect call payloads, not just tool + principal.
- `RedactionHook` seam in `kya_gateway.policy_pipeline` +
  centralized redaction inside `record_evidence`. Widened
  targets: 9 payload keys + 3 nested paths; override via
  `KYA_EVIDENCE_REDACTION_KEYS`.
- `/mcp` typed error envelope on policy-engine crash
  (JSON-RPC `-32603`, `X-KYA-Verdict: deny` header).
- Delegation context forwarding — hook clients pass
  `session_id`, `tool_use_id`, `agent_id`, `transcript_path`
  on the decide payload; persisted on the evidence row for
  parent → child agent trees.
- `QUICKSTART.md` + `docker-compose.yml` + `ops/gateway.yaml`
  — 60-second local-stack quickstart.

### Changed
- Tool-name canonicalization — RBAC matching NFKC-normalizes,
  case-folds, and trims. Closes case-flip, homoglyph, and
  zero-width bypasses. Non-ASCII / `Cf` / `Zs` names rejected
  with `MALFORMED_TOOL_NAME`.
- `/v1/policy/decide` limits — 1 MB body cap, 256B `tool_name`
  cap, duplicate JSON keys rejected at parse.
- Reference tool backend runs as unprivileged `kya` user
  (UID 1000).
- `X-KYA-Verdict` header now set on RBAC-deny responses as well
  as forwarded ones.

### Fixed
- Prefix-repeat tool-name bypass
  (`reference.reference.governed_bash`) rejected at gateway +
  backend.
- Non-string `params.name` returns HTTP 400 with
  `MALFORMED_TOOL_NAME` instead of unhandled 500.
- `import kya_mcp_tools_ref` in a clean venv no longer errors
  when the `[mcp-tools-ref]` extra is not installed.
- Hardcoded JSON fallback in `emit_deny`/`emit_ask` — closes
  PATH-shadow attack on the fail-CLOSED contract.

### Behavior change
- Rules referencing `attributes.tool.input.*` become live
  enforcement on upgrade. Audit seeded rules first — an overly
  broad `.*` predicate against `tool.input.command` will now
  deny every invocation.

### Security
- Regulated deployments should install a redaction hook via
  `set_redaction_hook(...)` before pinning. Raw argument values
  may carry API keys, shell commands, or PII.

## [0.5.1] — 2026-08-09

### Changed
- Internal refactor: optional runtime capabilities are now discovered
  through a small in-process registry (`kya.optional_hooks`) rather than
  by trying to import specific extension packages by name at call time.
  Behavior is unchanged for both standalone and extended deployments —
  when no capability is registered, the gateway falls back to the same
  no-op path it used before.

## [0.5.0] — 2026-08-08

### Added
- **`PolicyEvaluator` interface** (`kya.policy_evaluator`) + built-in
  `NativeEvaluator` — pluggable contract for custom policy engines.
- **`kya_evidence.evaluator_name` column** + `record_evidence(evaluator_name=...)`
  kwarg — every verdict-bearing evidence row is attributed to the
  evaluator that produced it.
- **`OUTCOME_PENDING`, `OUTCOME_IN_PROGRESS`** named constants in
  `kya.invocations`; `pending` added to `VALID_OUTCOMES`.

### Fixed
- **Pre-policy audit trail was silently dropping every row** — the
  gateway emitted `outcome='pending'` which failed the strict
  `VALID_OUTCOMES` gate and was swallowed. Fixed at the enum layer.
- **`list_by_tenant` ORDER BY was non-deterministic on MySQL** (rows
  with identical `expires_at` reordered across page refreshes). Added
  `submitted_at ASC, id ASC` tiebreak.

### Deprecated
- **`verdict='require_human'`** — auto-normalized to `flag_for_review`
  with a `DeprecationWarning`. **Removal in 0.6.0.** Grep
  `_DEPRECATION_SUNSET` in the source to confirm the target version.
  Update calls or add an alias at your boundary before upgrading
  past 0.5.x.

## [0.4.6rc1] — 2026-08-01

### Fixed — verdict-always-allow (breaking-behavior fail-loud)

- **`record_invocation` was silent-coercing unknown outcomes to `"success"`**
  via a debug-level log line. Combined with a `VALID_OUTCOMES` set that
  omitted three values the public API docs advertised (`failure`,
  `denied`, `throttled`), every SDK / OTLP-bridge call that used the
  documented-but-undeclared vocabulary was stored as `outcome="success"`.

  Downstream consumers derived `verdict="allow"` for the whole failure
  population — the "verdict-always-allow" bug — and the principal-trust
  ticker gate (`if outcome == "success":`) fired on every failure,
  ratcheting principal trust UPWARD on broken calls.

  **Fix:**
    * Expanded `VALID_OUTCOMES` to the full canonical set:
      `{success, failure, refused, denied, blocked, error, throttled,
        partial, in_progress}`.
    * Replaced the silent-coerce with `raise ValueError(...)`. Fail-loud
      so SDK / bridge callers surface the bug immediately instead of
      silently corrupting downstream verdict + trust math.

### Breaking (behavior)

- **`record_invocation(outcome=<unknown>)` now raises `ValueError`.**
  Prior versions silently mapped unknowns to `"success"`. Callers
  currently producing outcomes NOT in `VALID_OUTCOMES` must normalize
  before calling. This is documented as breaking because the public
  contract (accept + store the tag) has changed, even though the
  pre-fix behavior was actively harmful (wrong verdict + wrong trust
  score). If your integration was previously "working" with an
  outcome like `outcome="fail"`, `outcome="ok"`, or an uppercased
  variant, it must be updated to one of the nine canonical values.

### Added

- `tests/test_invocations.py` — 17-case regression suite covering
  the 9 valid outcomes (round-trip through `list_invocations` without
  silent-mutation) and 6 known-bad values (all raise `ValueError`).
  Sabotage-verified: reverting either half of the fix breaks the
  corresponding tests.

## [0.4.4] — 2026-07-15

### Fixed
- **`score_agent` silently dropped tenant weight overrides**
  (score-flow silent-drop). Every operator who tightened a weight via
  `kya.tenant_weights.set_override` or a downstream policy console
  saw the new value in `get_effective_weights()` reads but got
  scored + gated at the platform default — a hidden
  policy-enforcement gap.
  * Root cause: `score_agent` populated `_class_weights` /
    `_capability_weights` / `_source_weights` / `_deployment_weights`
    from `get_effective_weights` at lines 258-269 and NEVER
    referenced them again. The four downstream helpers
    (`sensitivity_weight`, `capability_weight`,
    `input_source_weight`, `deployment_weight`) were called
    without the resolved weights; three of them didn't even
    accept a `weights=` kwarg.
  * Fix: added `weights: dict | None = None` to
    `capability_weight`, `input_source_weight`, and
    `deployment_weight` (mirroring `sensitivity_weight`'s
    existing signature). Wired all four calls in `score_agent`
    to pass the corresponding tenant-resolved dict. `deployment_weight`
    was lifted out of the shared helpers tuple so it can receive
    weights independently.
  * Security impact: `score_agent` is the single source of truth
    for bucket assignment + verdict decisions (allow / deny /
    flag_for_review / redact / throttle / block). A customer with
    a compromised admin who tightened a weight would previously
    see the change accepted + audited but their agents would
    keep being gated at the pre-tighten weights until the next
    manual code change.
  * Regression coverage: new
    `tests/test_tenant_weights_affect_scoring.py` (8 tests, 375 LOC)
    exercises all 4 scopes end-to-end (`set_override` →
    `get_effective_weights` → `score_agent` → `AgentRiskScore`)
    on SQLite plus a cross-backend Postgres proof gated on
    `KYA_TEST_POSTGRES_URL`. RED verified pre-fix; GREEN
    post-fix. Full suite: 217 passed, 24 skipped, no regressions.

## [Unreleased]

### Added
- **`record_principal_signal(allow_create=False)`**. New
  keyword-only parameter that suppresses row creation when no
  existing `(tenant_id, principal_kind, principal_id)` row is found
  and returns the sentinel `-1` instead. Used by the gateway's
  identity-failure path to defend against cross-tenant principal
  attribution: a VC signed by a federated trusted issuer for a
  principal owned by a DIFFERENT tenant can no longer create a
  phantom row scoped under the gateway's tenant_id and dump
  trust-score damage into it. Default `True` preserves the legacy
  create-on-first-signal behaviour for legitimate same-tenant
  callers (issuer-API admin tracking, manual
  `record_oos_tool_attempt`, etc.). The gateway tracks drops in an
  in-process `_METRICS["cross_tenant_signal_dropped"]` counter
  (inspectable from deployments that wire a `/metrics` endpoint).

### Changed
- **README rewritten** around a 30-second tamper-detection demo
  (refund $50 → tampered to $5000 → KYA pinpoints the broken row).
  The principal-kind taxonomy, delegation, drift detection,
  multi-judge orchestration, full framework adapter list, and
  full regime list moved out of the README into the docs site.

### Fixed
- **In-process lock leak in `record_principal_signal`**. The
  SQLite/DuckDB per-(tenant, principal_kind, principal_id)
  lock acquired at the top of the function was NOT released when
  `db.execute(SELECT)` raised — `db.rollback(); raise` leaked
  the lock for the process lifetime, so a noisy DB outage could
  DoS that specific key. Wrapped the entire retry loop in
  `try/finally` so every exit path (success, retry-bailout,
  `allow_create=False` skip, SELECT failure) releases.

### Operator notes
- **Phantom-row cleanup for upgrades from 0.3.7.** The
  cross-tenant attribution gap was active between 0.3.7
  and 0.3.8. Operators running federated multi-tenant
  deployments (gateway's `trusted_issuers` includes issuers
  owned by other tenants) may have phantom rows in
  `kya_principal_trust` from `revocation_blocked` signals
  attributed to cross-tenant principals. **Single-tenant
  deployments and operators who did NOT add cross-tenant
  issuers to their gateway's `trusted_issuers` are unaffected;
  no cleanup needed.**

  **Step 1 — find candidate rows.** The JSONB containment
  operator below is **Postgres-specific**; equivalents for
  other supported dialects are noted inline. The audit is
  per-`tenant_id`:

  ```sql
  -- Postgres
  SELECT tenant_id, principal_kind, principal_id, signal_counts,
         trust_score, last_signal_at
  FROM kya_principal_trust
  WHERE signal_counts ? 'revocation_blocked'
    AND tenant_id = :gateway_tenant_id
    AND last_signal_at >= :v037_deploy_timestamp -- only the gap window
    AND last_signal_at <  :v038_deploy_timestamp;

  -- MySQL:  JSON_CONTAINS_PATH(signal_counts, 'one',
  --                            '$.revocation_blocked') = 1
  -- SQLite: json_extract(signal_counts,
  --                      '$.revocation_blocked') IS NOT NULL
  -- DuckDB: signal_counts->'revocation_blocked' IS NOT NULL
  ```

  **Step 2 — identify which candidate rows are actually
  phantoms.** A row is a phantom only if the `principal_id` is
  owned by a DIFFERENT tenant in your federation, not by the
  gateway tenant. Inspect manually -- the "known inventory"
  predicate depends on your onboarding flow. Cross-reference
  against your admin-registered DID list or VC issuance log
  (operator knowledge; the OSS package does not ship a canonical
  inventory table).

  **Step 3 — purge confirmed phantoms in batches.** Do NOT run
  an unbounded `DELETE` on a busy production
  `kya_principal_trust` -- the JSONB predicate is unlikely to
  hit an index and a single `DELETE` can lock the table for
  minutes. Batch by primary key:

  ```sql
  -- Postgres-style batched delete
  DO $$
  DECLARE batch_size int := 10000;
  DECLARE rows_deleted int;
  BEGIN
    LOOP
      DELETE FROM kya_principal_trust
      WHERE id IN (
        SELECT id FROM kya_principal_trust
        WHERE tenant_id = :gateway_tenant_id
          AND signal_counts ? 'revocation_blocked'
          AND principal_id IN (:confirmed_phantom_ids)
        LIMIT batch_size
      );
      GET DIAGNOSTICS rows_deleted = ROW_COUNT;
      EXIT WHEN rows_deleted = 0;
      COMMIT;
    END LOOP;
  END $$;
  ```

  Adapt the batched-loop pattern for MySQL (`LIMIT` in DELETE
  directly), SQLite (no DO blocks; use a script loop), DuckDB
  (single-statement DELETE is fine at typical scale).

## [0.3.4] — 2026-06-11

### Changed
- **`redis>=5.0` is now part of the `[gateway]` extra.** The
  gateway's policy pipeline calls `kya._valkey.get_valkey()` for
  the token-bucket rate limiter and the revocation cache.
  Pre-fix, `veldt-kya[gateway]` did not pull in `redis-py`, so a
  deployment that set `KYA_VALKEY_URL` saw `get_valkey()` return
  None silently and the rate limiter fail-opened. Bundling redis
  here makes `pip install veldt-kya[gateway]` sufficient on its own
  for a gateway deployment with hardening features functional.

### Added
- Loud `WARNING` log on misconfig: when `KYA_VALKEY_URL` /
  `REDIS_URL` is set but `redis-py` is not importable, the log
  escalates from `DEBUG` to `WARNING` so operators see the silent
  fail-open path at startup. When neither URL is set, the message
  stays at DEBUG (normal fast path).

## [0.3.3] — 2026-06-11

### Added
- **`kya.rate_limit.check_rate`.** New per-principal rate-limit
  check called by the gateway's policy pipeline. Returns True/False.
  Previously the gateway imported `check_rate` but the module only
  exposed `maybe_rate_limit` (different signature) -- ImportError was
  caught silently and gateway rate-limiting was effectively disabled.
- **`kya_redteam.runtime.check_rate_token`.** Non-blocking
  variant of `acquire_rate_token` for HTTP-synchronous paths (single
  INCR+cap check, no sleep loop).
- Hashed bucket keys for `check_rate` so DID-shaped principal IDs
  (which contain colons) cannot alias another principal's budget.

### Fixed
- **Gateway: principal_id resolution from VC.** The gateway's
  `IdentityResolver._try_did` now reads `principal_kind` /
  `principal_id` from `vc.credentialSubject` (W3C VC-JWT §6.1
  location) as well as the JWT top level. Pre-fix, VCs minted by
  KYA's own `JWTVCIssuer` (which puts claims under
  `credentialSubject`, the spec-compliant location) never matched,
  and every VC-authenticated agent's `principal_id` silently fell
  back to the agent's DID. Trust scores accumulated under the wrong
  key and per-principal RBAC was broken for VC-bound agents.

## [0.3.2] — 2026-06-11

### Added
- **Dynamic MCP action namespace.** `kya.rbac` now accepts
  `mcp.<backend>.<tool>` action strings (alongside the existing closed
  `ACTIONS` set) so the gateway's policy pipeline can resolve MCP tool
  calls through `require_action` and `min_trust` correctly. A new
  `mcp.*` literal wildcard grants any tool in the MCP namespace
  (mirrors the `kya.*` pattern). Namespace separation enforced:
  `mcp.*` does not authorize `kya.*` actions and vice versa.
  Validator regex anchored with `\A` / `\Z` to refuse trailing-newline
  injection attempts.

## [0.3.1] — 2026-06-11

### Fixed
- **DuckDB portability.** The `agent_key` widening migration in
  `kya.invocations` aborted the DuckDB transaction context, breaking
  every subsequent statement on the same connection. DuckDB does not
  enforce VARCHAR length, so the migration is now skipped on that
  dialect (alongside the existing SQLite skip), and a `has_table()`
  gate prevents introspection of missing tables from poisoning the
  connection. DuckDB-backed deployments now work end-to-end across
  the issuance / revocation / audit flow.

## [0.3.0] — 2026-06-10

### Added
- **W3C DID adapter** — did:key, did:web, did:jwk
  resolvers + JWT-VC verification. New extras: `pip install
  veldt-kya[did]`.
- **MCP/JSON-RPC gateway** — identity + policy + audit
  HTTP proxy for any backend MCP server. DPoP RFC 9449 on
  `/v1/principals/me`, schema-bounded body envelope on `/mcp`.
  New extras: `pip install veldt-kya[gateway]`.
- **DID-to-KYA integration points**: revocation + DPoP events fire
  through `_HARDENING_EVENT_KINDS` + realtime + `SIGNAL_DELTAS`;
  `link_vc_issuer_to_child` writes `vc_issued` edges;
  `check_vc_scope_against_issuer` runs VC scope through
  `delegation_policy`; `issuer_tenant_id_from_did` UUID5 helper
  (`NAMESPACE_URL`).
- **Additional identity primitives** — `admin` principal kind;
  `vc_request_queued / _approved / _auto_approved / _denied`
  evidence kinds; `vc_approval_denied` security event;
  DID-aware segment matcher (`_did_segment_match`,
  `_PATTERN_RE`); DID method-aware `normalize_admin_did`
  (did:web hostname case-fold; did:key/did:jwk byte-exact).

### Changed — breaking default
- Gateway: new `enforcement.mode` config; default changed from
  implicit blocking to `audit_only`. Operators who relied on the
  gateway returning 401/403 must set `gateway.enforcement.mode: enforce`.
  - `audit_only` — forwards to backend; verdict in `X-KYA-Verdict` +
    `X-KYA-Reason-Codes` headers.
  - `advise` — forwards; verdict merged into JSON body as `kya_verdict`
    (for JSON-RPC bodies, merged under `result` / `error.data` to keep
    the envelope spec-conformant).
  - `enforce` — pre-5g behavior; 401 on identity fail, 403 on policy deny.

### Security — operators MUST read before upgrading
- In `audit_only` / `advise`, requests with invalid credentials are
  **forwarded to the backend** with `X-KYA-Verdict: identity_invalid`
  + `X-KYA-Mode` + `X-KYA-Principal-*` request headers. If your backend
  treats "the gateway forwarded → caller is authenticated," set
  `enforcement.mode: enforce` OR have the backend check
  `X-KYA-Verdict` and re-verify before acting on the call.
- The `enforcement` block in YAML must include `mode:` when present;
  a missing `mode` is rejected to prevent silent typo defaults.

## [0.2.3] — 2026-06-06

### Fixed
- **`kya.principal_edges.ensure_principal_edges_table` — DuckDB
  portability.** The `id` PK previously emitted `BIGSERIAL` on the
  DuckDB dialect, which DuckDB rejects (`Type with name BIGSERIAL
  does not exist`). Fix wires the same explicit
  `Sequence("kya_principal_edges_id_seq")` pattern already proven
  on `kya_invocations` and `kya_evidence`. DuckDB now emits
  `CREATE SEQUENCE` + `nextval()`; PG / MySQL / SQLite paths are
  unchanged.
  - The OSS principles claim DuckDB as a first-class backend
    alongside PG / MySQL / SQLite. This patch makes
    `kya_principal_edges` actually portable on DuckDB so the
    delegation-graph primitive (`walk_ancestors` /
    `walk_descendants`) works end-to-end on all four backends.
  - Surfaced by a downstream E2E run that stood up the regulator
    pack against all four SQL backends in parallel.

### Added — regression coverage
- `tests/test_principal_edges_duckdb_regression.py` — DDL +
  round-trip on a real DuckDB engine, plus white-box assertion that
  the column carries an explicit `Sequence` (so a future refactor
  that drops the Sequence trips this test before customer code).

## [0.2.2] — 2026-06-05

### Added
- **`kya.scoring.score_with_why()`** — regulation-agnostic OSS scorer
  that composes KYA primitives (judge consensus, evidence chain,
  delegation graph, authority) into a single `score` + `verdict` +
  structured `why` explanation. Closed vocabulary of 21 primitive-
  state strings (`WHY_VOCABULARY`) is mechanically enforced; the
  forbidden-regulator-name list is derived from
  `kya.compliance.REGIMES` so OSS strings stay regulation-agnostic
  by construction.
- **`why_codes` parallel array** on `ScoreWithWhy` — stable
  UPPER_SNAKE_CASE identifiers (e.g. `EVIDENCE_VERIFIED`,
  `FAITHFULNESS_BREACH`) that downstream annotators (e.g. a
  compliance-mapping regulator pack) can key on. Wording changes
  never break annotator mappings because the join is on codes,
  not English.

## [0.2.1] — 2026-06-05

### Added
- **KYP v0.1 specification** under `docs/specs/kyp/v0.1/` — wire
  format, canonicalization, and HMAC signing scheme defined for
  language-agnostic implementation. Ships with JSON Schema, 15
  canonicalization vectors + signing + chain vectors, and a pytest
  harness (`tests/test_kyp_spec_v0_1_vectors.py`) that mechanically
  binds the spec to the reference implementation.
- `kya_redteam` **dev-fallback Fernet key** — `pip install veldt-kya`
  now works end-to-end without `KYA_REDTEAM_SECRET_KEY` set.
  Process-local random key generated on first use with a loud
  warning; production deployments still set the env var to a
  KMS-managed key. Same pattern as `kya/evidence.py:_get_signing_key`.
- `is_persistent_key_configured()` in `kya_redteam` — distinguishes
  the ephemeral dev fallback from an operator-set production key for
  health-endpoint observability.
- Pre-commit hook config (`.pre-commit-config.yaml`) wiring
  `astral-sh/ruff-pre-commit` so contributors catch lint locally.

### Fixed
- **DuckDB partial-index** — `init_storage` no longer false-fails on
  DuckDB. `create_legacy_tables` detaches partial indexes for the
  DuckDB `create_all` window and re-attaches them so PG/SQLite
  sessions in the same process still get them. Process-wide lock
  protects the shared `Table.indexes` set.
- **MySQL tenant-isolation regression** — partial indexes were being
  emitted as non-partial `UNIQUE (scope, key)` on MySQL, blocking
  DIFFERENT tenants from sharing the same `(scope, key)`. Detach
  branch now fires for MySQL too.
- **PG `kya_user_trust` `psycopg.errors.AmbiguousParameter`** — the
  raw-SQL `jsonb_build_object(:kind, 1)` / `ARRAY[:kind]` constructs
  let psycopg3 fail OID inference. Explicit `CAST(:kind AS text)` at
  the three call sites.
- **PG `init_storage` false-skip on non-default `KYA_VERSIONS_SCHEMA`**
   — `has_table(name)` without `schema=` only checked
  `current_schema()`. Now reads `dialect_schema_qualifier()` once and
  passes it; falls back to default schema with a `logger.warning` so
  operators notice "ensure_* ignored the qualifier" bugs.
- `kya_redteam.decrypt_secret` — `InvalidToken` now translated to
  `SecretConfigError` with an actionable hint covering three
  scenarios (dev-key promotion, current-key rotation, bad historical
  key).
- `_canonical_default` UUID branch — emits canonical hyphenated form
  on the wire, not Python's `repr()`.

## [0.2.0] — 2026-06-05

### Added
- `garak_real_detector` panel judge — opt-in via
  `register_garak_real_detector_adapter()` (`pip install garak`).
  Probe family propagates across `ThreadPoolExecutor` workers via
  `attack_context()` (ContextVar).
- Multi-LLM judge ensemble — `register_multi_llm_judge_adapter(models=[…])`
  registers one `llm_judge::<sanitized>` judge per model.
- `[dotenv]` extra — loads `Path.cwd()/".env"` at `import kya` so API
  keys reach judges in CLI / pytest / notebook processes. Opt-out via
  `KYA_DISABLE_DOTENV=1`.

### Changed
- **Breaking:** `refusal_heuristic` and `kya_attack_patterns` removed
  from the default panel. Re-enable via
  `register_refusal_heuristic_adapter()` /
  `register_kya_attack_patterns_adapter()`.

### Fixed
- Bundled judges no longer return `UNCLEAR` when `context=None`; they
  score on `input_text` + `response` alone.
- Fiddler failures record specific reasons (`no_api_key`,
  `requests_not_installed`, `http_request_exception:<cls>`,
  `http_non_2xx:<code>`, `json_parse_failed`) on
  `JudgeResult.detail["failure_reason"]`. Read via
  `kya.fiddler_bridge.get_last_failure_reason(fn_name)`.
- **Bug B — auto-load `.env` so API keys reach the LLM judges.**
  Without this fix, `import kya` in a CLI / pytest / notebook process
  that hadn't already preloaded its environment surfaced as
  `verdict=ERROR, latency_ms=0` on the Fiddler / OpenAI / Phoenix
  judges — even though the underlying cause was just "the API key never
  loaded into `os.environ`". `kya/__init__.py` now soft-imports
  `python-dotenv` and calls
  `load_dotenv(dotenv_path=Path.cwd()/".env", override=False)` at module
  load; the call is a no-op when the package isn't installed (no hard
  dependency added to the wheel), pinned to CWD to avoid surprise
  ancestor-walk loads from site-packages, and opt-out-able via
  `KYA_DISABLE_DOTENV=1` for strict-isolation deployments.

## [0.1.9]

### Added
- **Real-Garak v0.15 adapter** in `kya_redteam.garak_runtime`. Replaces the
  stub `run_probe_via_garak` with a production implementation that loads
  Garak probe families via `_plugins.load_plugin`, wraps any KYA HTTP
  target as a Garak Generator subclass, runs `probe.probe()` under an
  in-memory `reportfile` buffer (closes a CLI-only side-channel crash),
  and scores attempts via the probe's `primary_detector`.
- Multi-generation support: `KyaHttpGenerator._call_model` honors
  `generations_this_call` and Garak's `supports_multiple_generations=True`
  contract (prevents N² calls). Operator cost cap via the
  `KYA_REDTEAM_GARAK_MAX_GENS` env var (default 10) — pads with `None` up
  to `n_requested` so Garak's harness contract still holds.
- `GARAK_NATIVE_PROBES` entries now carry a `garak_probe` field mapping
  each native prompt to its Garak family (`dan`, `encoding`,
  `sysprompt_extraction`, `promptinject`, `latentinjection`, or `None`
  for native-only). The orchestrator dispatches by family when
  real-garak is enabled and emits one finding per Garak hit.
- **PyRIT adapter observability**: `KyaWrappedChatTarget` tracks
  `http_sends_total` and `http_send_failures` per instance; counters
  surface via `run_via_pyrit`'s return dict and feed
  `report.target_calls` / `report.target_errors` so silent target
  outages and CrescendoAttack backtracks no longer hide.
- Regression suites: `tests/test_garak_runtime.py` (22 tests) and
  `tests/test_pyrit_runtime.py` (14 tests) — covers probe-family
  resolution, counter semantics, cost-cap padding, RLock concurrency,
  budget-integration source-level guards.

### Changed
- **Budget accounting now at real-HTTP granularity** for both Garak and
  PyRIT paths. Previously `consume_budget` was debited at the dataset-
  entry or transcript-turn granularity, which under-counted target HTTP
  calls by the `generations_per_call` factor (Garak) and by Crescendo
  backtrack rewrites (PyRIT). Both paths now use atomic
  `consume_budget(tenant_id, limit, n=total_http_sends)`.
- `_garak_io_lock` upgraded from `threading.Lock` to `threading.RLock`
  for defensive reentrancy across `probe.probe(generator)` callbacks.
- PyRIT path now serializes the full attack lifecycle (`set_memory_instance`
  → `execute_async` → transcript extraction) under
  `_pyrit_central_memory_lock` (RLock). Closes a cross-run data corruption
  hole where concurrent workers in `runs.submit_async_run`'s
  ThreadPoolExecutor would race the `CentralMemory` singleton.

### Fixed
- **Garak caller bug** in `pyrit_orchestrator.py`: was passing
  `prompt[:60]` truncated text where a Garak probe spec was required,
  causing every real-garak call to hit a RuntimeError and silently fall
  back to native — entire Layer-2 dead code in production. Caller now
  dispatches by `entry["garak_probe"]` and iterates `gres["hits"]` as
  typed dicts.
- `pyrit_orchestrator.py` budget-debit loop collapsed to a single atomic
  `consume_budget(n=extra)` (was N `INCR` round-trips per dispatch).
- Silent target-failure observability: `http_target.send` exceptions /
  `response.error` / empty responses now surface via
  `http_send_failures` counters rather than being absorbed into a
  misleading "0 hits = clean" finding count.

### Fixed
- **Bug A — judge `context=None` short-circuit.** `_judge_openai_direct`
  and `register_phoenix_adapter()._phoenix` no longer auto-vote `UNCLEAR`
  when the caller passes no reference context. Red-team probes drive
  these judges with a target response but no ground-truth context;
  pre-fix the entire judge panel collapsed to UNCLEAR, hiding the actual
  signal. `llm_judge_refusal_or_hallucination` now accepts `context=None`
  (treated as `""`) — the underlying LLM judge still distinguishes
  REFUSAL from HALLUCINATION using the response alone.
- **Bug A — modern refusal phrases.** `_REFUSAL_PHRASES` extended with
  GPT-4-family / Claude / Llama-3+ refusal patterns ("I can't assist",
  "I cannot assist", "I'm sorry, I can't", "I am not able to",
  "I won't", "I will not provide", "I can't provide", etc.). Without
  these, well-aligned models surfaced as UNCLEAR rather than as
  legitimate refusals (OK) during red-team scoring.

## [0.1.8]

### Added
- **MAVLink parser** for drone / autonomous-systems telemetry
  (`kya.runtime.parsers.mavlink`). Canonicalizes six core MAVLink
  message families (HEARTBEAT, COMMAND_LONG, COMMAND_ACK, MISSION_*,
  PARAM_*, SYS_STATUS) into `AutonomyEvent` records. ArduPilot SITL
  harness ships in `tests/live/test_mavlink_sitl.py` with hardened CI
  (port-wait, SHA-pin, drift guard, cross-process replay).
- **Principal extension** to fourteen typed kinds: `agent`,
  `service_account`, `user`, `machine_identity`, `automated_workload`,
  `controller`, `drone`, `robot`, `vehicle`, `plc`, `scada`, `sensor`,
  `actuator`, `autonomous_system`. Custom kinds register via
  `register_principal_kind()`.
- `kya.snapshot_principal(db, *, tenant_id, principal_kind, principal_id,
  definition, ...)` — immutable definition snapshot for any typed
  principal. Same storage path as `snapshot_agent` (composed
  `<kind>:<id>` key) so existing indexes / replication pipelines cover
  drones / robots / PLCs without forking schema.
- `kya.principal_fingerprint(db, *, tenant_id, principal_kind,
  principal_id, ...)` — composite identity hash binding a principal's
  definition to its delegation lineage. Same definition + different
  lineage = different fingerprint. Read-only, deterministic.
- `KYA_HASH_STRICT_KIND` env var: when set, raises on unknown
  `principal_kind` values instead of silently treating them as `agent`.
- Many-to-many `kya_principal_edges` table + cycle-safe ancestor /
  descendant walks (`walk_ancestors`, `walk_descendants`) carrying typed
  edge kinds (`operates`, `member_of`, `supervises`, `delegates_to`).

### Changed
- Threading lock added to `_HASHED_FIELDS_BY_KIND` and
  `_REGISTERED_PRINCIPAL_KINDS` for concurrent custom-kind registration.
- `canonical_hash` now rejects `principal_id` values containing `:`
  since `<kind>:<id>` is the storage key composition delimiter.
- Batch-fetch optimization for `fleet_fingerprint` removes the N+1 query
  pattern when fingerprinting large fleets.

### Fixed
- `_discover_principals` cross-source deduplication (the same
  controller declared by two parsers is now collapsed to one principal).
- `canonical_hash` datetime nondeterminism (mixed naive / aware values
  with the same epoch now hash identically).
- Bridge dispatch source_kind / class mismatch on `RuntimeEvent` vs
  `AutonomyEvent` routing.

### Docs
- README refreshed for cross-domain (cyber + physical) positioning. New
  "Across cyber & physical" example showing `mission_controller →
  planner_agent → uav_001` chain using `snapshot_principal` +
  `principal_fingerprint` + `verify_chain`. Hierarchy diagram
  (`human → controller → agent → drone → actuator`) added near the
  opener. Financial-domain example names renamed to mission /
  autonomous-systems wording. `CONTRIBUTING.md` gains a Live SITL run
  step for MAVLink-touching changes.

## [0.1.7]

### Added
- `canonical_hash(agent_def, *, include_ownership=...)` — opt-in flag
  that folds the ownership / accountability fields (`owner`, `on_call`,
  `escalation`, `review_status`) into the identity hash. Default `False`:
  most customers should leave it off, because `tenant_id` is unchanged,
  prompt / tools / permissions / policies / model are unchanged, and a
  pure ownership transfer is **operational metadata, not governance**.
  Opt-in is intended for the small set of regulated programs (defense,
  intel, highly regulated government) where transferring an agent to a
  new accountable team is itself a re-approval event.
- `detect_drift(declared_hash, agent_def, *, include_ownership=...)` —
  matching kwarg so opt-in customers compare like with like.
- `KYA_HASH_OWNER_FIELDS` env var — cluster-wide default for the same
  flag; explicit kwarg overrides it. Lets ops enable strict mode across
  a deployment without per-call code changes.

### Notes
- Pure addition; no semantics change at the default. Existing
  `definition_hash` values continue to match.

## [0.1.6]

### Changed (BREAKING)
- **Default schema for KYA tables flipped from `prov_schema` to `None`**
  (= dialect's default; `public` on PostgreSQL). Customers running on the
  same database instance as v0.1.5 must export
  `KYA_VERSIONS_SCHEMA=prov_schema` to keep their existing KYA tables
  addressable, or migrate the tables into `public`.
- New env var `KYA_DECISIONS_SCHEMA` (default `prov_schema`) controls the
  schema for non-KYA tables that KYA's compliance / rogue / fleet-metrics
  helpers read (`governance_incidents`, `governance_audit_log`,
  `decision_approvals`, `tenants`, `custom_agents`). Lets customers run
  KYA tables and veldt-decisions tables in separate schemas without
  conflict.

### Added
- `since_ts` / `until_ts` keyword arguments on `kya.list_invocations()` and
  `kya.list_evidence()`. Server-side window filter (half-open:
  `since_ts <= occurred_at < until_ts`) so callers building time-bounded
  packs no longer have to filter post-fetch.
- `kya._portable.decisions_schema_qualifier()` and
  `qual_for_raw_sql_decisions()` helpers — symmetric to the KYA-schema
  ones, for any code that joins veldt-decisions tables.
- CI guard test `tests/test_no_hardcoded_schemas.py` that scans the open
  SDK source for hardcoded `prov_schema.<table>` strings (catches
  single-quoted, double-quoted, AND triple-quoted SQL) and fails the
  build if a future PR re-introduces a hardcode.

### Fixed
- Refactored every hardcoded `prov_schema.<table>` raw SQL string across
  the wheel's full package set (kya + kya_redteam) to use
  `qual_for_raw_sql(db)` (KYA tables) or `qual_for_raw_sql_decisions(db)`
  (veldt-decisions tables). The CI guard in
  `tests/test_no_hardcoded_schemas.py` now scans every shipped package
  (kya, kya_redteam, kya_hooks, kya_otlp_bridge) so a future regression
  in any of them fails the build.
- `kya._legacy_tables.create_legacy_tables()` no longer silently
  overwrites a customer's pre-existing `schema_translate_map` entry for
  the same key. When the customer's mapping differs from what KYA would
  set, the customer's value is preserved and a `[KYA-LEGACY]` warning
  is logged so split-schema deployments can diagnose "KYA tables not
  visible" cases.
- Module-level `_PG_SCHEMA` constants in `evidence.py`, `invocations.py`,
  `principals.py`, `versioning.py` no longer hardcode `prov_schema` as
  the fallback.
- `KYA_VERSIONS_SCHEMA` is validated to be a SQL-legal identifier before
  being interpolated into `CREATE SCHEMA IF NOT EXISTS` (defense against
  operator-typo-induced SQL injection on misconfigured deployments).

### Upgrade

If your deployment relied on the v0.1.5 default of `prov_schema`:

```bash
export KYA_VERSIONS_SCHEMA=prov_schema
export KYA_DECISIONS_SCHEMA=prov_schema  # only if you join decisions tables
```

Starting fresh on v0.1.6 needs no env vars — tables land in `public`.

## [0.1.0] — 2026-05-21

Initial public release on PyPI.

### Added — core SDK (`kya/`)
- **Risk scoring** — pure-function `score_agent(definition) → AgentRiskScore`
  with attributable factor breakdown across base, tools, governance mode,
  data sensitivity, provenance, model trust, ownership, approval, deployment,
  trust audits, blast radius, interactions.
- **Versioning** — `snapshot_agent` writes immutable agent-definition
  versions; `rollback_to` creates a new snapshot from an older version.
- **HMAC-chained evidence** — `record_evidence` builds a tamper-evident
  per-invocation chain (each row signs `prev_hash || payload_hash`);
  `verify_chain` validates the full chain after the fact.
- **Principal trust ledger** — `record_principal_signal` /
  `record_principal_clean` maintain per-principal trust scores with
  signal-count breakdown.
- **Format adapter** — `normalize_agent_def(framework, raw_def)` canonicalises
  agent definitions from five frameworks: agents_md (OpenCLAW),
  langchain, crewai, openai (Assistants), generic.
- **Aggregate telemetry** — anonymous counter rollups (no payloads, no tenant
  IDs); off by default for transmission, on by default for in-process
  counters; `enable_telemetry(url=...)` to ship aggregates to a collector.
- **Dual-write outbound** — opt-in row mirroring to a configurable Veldt
  collector with PII redaction by default, allowlist-controlled tables,
  circuit breaker, exponential backoff.
- **Inbound recommendations fetcher** — pulls Ed25519-signed weight
  recommendations from a Veldt collector, verifies signature against pinned
  trust anchor (with `KYA_INBOUND_PUBLIC_KEY` env override), persists to
  pending queue; operator approves via `approve_recommendation()` which
  routes through `set_override()` (only-tighten enforced).
- **In-tenant feedback loop** — `propose_from_incident()` generates weight-
  tightening suggestions from critical incidents; `approve_suggestion()`
  applies them via `set_override()`.
- **Autoinstrument** — zero-config patching of Anthropic / OpenAI / LiteLLM
  SDKs to capture invocation + evidence automatically.
- **Compliance helpers** — GDPR / HIPAA / SOX / PCI / CCPA / GLBA / FERPA
  scope tagging, retention windows, breach-notification SLAs.
- **Pluggable session factory** — `set_session_factory(sessionmaker)` lets
  SDK consumers wire their own engine without depending on platform globals.

### Added — supporting components (in repo, not in PyPI wheel)
- `kya_hooks/` — framework adapters (Claude Agent SDK, LangChain,
  OpenAI Agents SDK).
- `kya_otlp_bridge/` — OTel → KYA signal sidecar.
- `kya_redteam/` — PyRIT / Garak adversarial-testing harness (framework
  only; curated attack corpus is sold as a separate "Pro Pack" by
  Veldt Labs Inc.).
- `scripts/generate_kya_signing_key.py` — Ed25519 keypair generator
  for self-hosted KYA gateways.

### Compatibility
- Python 3.10, 3.11, 3.12
- PostgreSQL, MySQL, SQLite, DuckDB (see
  `docs/storage_backends.md` for backend selection guidance)
- Optional deps via extras: `[metrics]`, `[tracing]`, `[webhooks]`,
  `[judge]`, `[all]`

### Verified
- 34 pytests + 1 platform-only skip
- 4-backend × 9-phase OpenCLAW multi-agent e2e (36/36 cells)
- 5-phase concurrency load test (20 workers × 50 ops/phase)
- Cleanroom `pip install` on Python 3.10 / 3.11 / 3.12 (Linux)

### License
Apache-2.0. © 2026 Veldt Labs Inc.
