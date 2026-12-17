# Changelog

**English** | [简体中文](CHANGELOG.zh-CN.md)

All notable changes to this project will be documented in this file.

## [Unreleased]

- Add non-null timezone-aware `updated_at` to `users` and `roles`, and both
  `created_at` and `updated_at` to `permissions`. User, role and permission
  list/detail responses, plus their shared resource responses, return both
  timestamps as ISO 8601 values without extra queries.
- Refresh update times from the database on actual SQLAlchemy row updates;
  reads and repeated requests with no changes preserve them. Role permission
  edits refresh the role timestamp through its existing version update, while
  changing only user-role bindings does not refresh the user row. Editing
  code-owned permission names, groups or route mappings does not refresh
  permission timestamps; permission APIs remain read-only.
- Order user lists by `created_at` descending, then `user_id` ascending for
  equal creation times, before pagination. Updating an account does not move it
  to the front; role list ordering remains unchanged.
- Document the existing-database handoff for the new timestamp columns. Users
  and roles may use their existing creation time as an initial update-time
  baseline; permissions require available historical records or an explicitly
  documented migration baseline for both fields. Unknown historical times
  cannot be reconstructed. Models do not alter an existing database or install
  triggers; hand-written SQL must maintain update times itself.

- Centralize password rules in `core/security/password_rules.py`. Every new
  password must include uppercase, lowercase, a digit and ASCII punctuation
  within the existing 8–32 character bounds. Registration, creation, change,
  reset and offline recovery share this check; login and old-password verification
  keep their independent input limits. Derive field descriptions and bilingual
  errors from the same rules.
- Centralize username bounds, allowed characters, reserved names and validation
  in `core/security/user_name.py`. Reuse them in request/query validation, ORM
  constraints and bilingual errors, including numeric/underscore variants of
  reserved names. Use the direct name `validate_user_name` throughout generated
  projects and maintained consumers.
- Exclude local agent configuration, installation backups, real environment
  files and private maintenance records from source uploads. Public navigation
  links only to distributable documentation; remove the obsolete CI step for
  the retired Redis topology test.
- Make generated file histories discard misplaced source-history rows as well
  as the normal record block. Align regression fixtures and type annotations
  with current user IDs, permission dependencies and repository contracts.

- Make route contracts readable without tracing dependencies: all 31 business
  endpoint docstrings now separate access conditions from required permissions,
  name exact `resource:action` permissions where applicable, and explain when no
  management permission is required. Explain `status_code`, `response_model`,
  `operation_id`, `responses` and `dependencies` next to the five route modules,
  including that OpenAPI response declarations do not execute authorization or
  rate limiting.
- Make rate limiting mandatory in every environment. Remove the enable switch,
  bypass branches, fixed operation-ID registry, old authentication-guard owner
  and compatibility shims. Put authenticated quotas beside their 26 handlers
  with `@actor_rate_limit(...)`; `RateLimitService` owns business checks, the
  HTTP dependency owns subject extraction, and the fixed-window primitive and
  policy definitions retain their narrower responsibilities.
- Keep CAPTCHA verification separate from quotas. The explicitly named
  `verify_and_consume_captcha` dependency delegates to `CaptchaService` and
  invalidates each CAPTCHA after its first answer, whether correct or incorrect;
  CAPTCHA issuance quotas still go through `RateLimitService`.
- Group the single Settings entrypoint by application, PostgreSQL, Redis,
  logging, JWT/session, rate limiting and probes. Move Redis node/endpoint
  profiles to `core/redis_config.py`, reuse the session Redis client for CAPTCHA
  and limits by default, and create a second client only when an independent
  limiter endpoint is explicitly configured. Hide the PostgreSQL URL from
  settings representations.
- Enforce a non-optional 1 MiB request-body ceiling against both declared and
  streamed size, returning HTTP 413 and business code `413001`, and add mandatory
  baseline security response headers. Focused offline verification covered 152
  route tests; 277 rate-limit/CAPTCHA tests with one live-Redis skip; 134
  configuration/middleware tests; 250 overlapping combined regressions; 10
  generator tests; and 22 release-validator tests. The release validator checked
  263 files successfully. The complete offline suite passed 863 tests with eight
  isolated-Redis skips, and strict mypy checked 156 source files. A freshly
  generated project passed its three starter tests, Ruff and strict mypy across
  82 files. PostgreSQL and Redis were not connected, and no migration, DDL,
  release, commit or push was performed.

- Use direct business names consistently across authentication routes, schemas,
  dependencies and `AuthService`. Rename shared response, logging, username,
  route-validation, CAPTCHA and user-creation owners to match their work. Replace
  the callback-based authentication guard wrapper with visible route steps:
  per-business limit, CAPTCHA, authentication or registration, then login-token
  issuance. Align authentication operation IDs with their handler names; use
  direct user-creation names and a single optional username in password policy
  checks instead of generic identity collections. Preserve paths, methods,
  request/response data, authorization and storage behavior. Update exporter,
  tests and current documentation together without compatibility wrappers.

- Keep the application entrypoint focused on lifecycle and explicit assembly.
  Move request logging, error response conversion and health routes/probes to
  their own modules. Use a cleanup stack to retain reverse release and cleanup
  after partial startup or teardown failure; preserve API and model contracts.
  Update generated reading guidance, tests and source-ownership validation.

- Validate field constraints from their syntax tree so multiline `Field` declarations
  and Chinese OpenAPI descriptions do not trigger false failures. Keep rejecting
  hardcoded runtime Chinese messages; add positive and negative coverage for strict
  integers, required fields, and permission batch bounds.

- Tighten beginner-facing code guidance: require comments to match callback
  invocation and actual check order, give long endpoint inputs and substantial
  response/audit mappings individual lines, and document public fields and query
  inputs in Chinese OpenAPI descriptions. Keep these static descriptions separate
  from Chinese/English runtime messages. Keep local maintainer guidance private
  and link public documentation to canonical references; generated projects keep
  their single README. Correct stale root README readiness revision requirements.
- Match the demonstrated method layout: keep the receiver and first input on
  the definition line, align remaining inputs individually and place the closing
  parenthesis in their column. Preserve keyword-only contracts and readable
  multi-argument business calls instead of collapsing them to fit 120 columns.
- Explain the maintained code for backend learners: document exact endpoint
  permissions and target boundaries, individual permission keys, model/schema
  fields, class constants, configuration units and meaningful processing steps.
  Distinguish visibility from write authority and flush from commit; carry the
  comments into generated projects and add a short reading path to their README.
  Runtime statements, defaults and API contracts remain unchanged.
- Align the maintained business chains with the approved auth_pay style plan:
  PermissionService owns catalog pagination/detail semantics; UserService owns
  administrator creation and password reset, while authentication owns signup,
  login and self-password changes. Split models and schemas by business, remove
  broad access/projection modules, and keep result builders with their owners.
  Centralize SQL in named repositories without moving transaction, locking or
  audit boundaries. Assemble the API version prefix once, distinguish authority
  and quota policy modules, and update generation and navigation documentation.
- Keep generated project documentation in one concise README. Stop exporting
  `SKILL_SOURCE.json`, `DATABASE_HANDOFF.md`, `LICENSE`, `NOTICE` and
  `THIRD_PARTY_NOTICES.md`; retain database prerequisites and necessary copied-code
  license text in the README, with the latter collapsed. Preserve source History
  and dependency configuration without creating a sidecar history manifest or
  assigning an open-source license to the whole application. Existing projects
  and the maintained Skill/asset legal files are unchanged.
- Use static GET/POST business routes, `/list` and `/detail` query endpoints,
  typed GET query parameters and validated JSON target IDs for POST commands.
  Preserve authorization, CAPTCHA and version preconditions. Group HTTP code
  into authentication, current account, users, roles and permissions, using
  concise decorators and readable business calls. Explain root dependency configuration.
- Add responsibility and dated file-version history to delivered Python files,
  preserving upstream entries and recording project generation with a supplied
  author or explicit maintainer role. Preserve valid JSON/legal formats without
  sidecar history files. Explain business Service/Repository stages, constants, units,
  query scopes and transaction boundaries in Chinese without changing behavior.
- Export new projects through a curated generator with application-specific
  metadata, a concise Chinese setup README, separate development
  dependencies and focused offline tests. Exclude historical migrations, SQL,
  operator tools, reference business permissions and caches. Users own migration
  generation, review, execution and initial database data; expose complete model
  metadata without connecting or creating tables.
- Validate new routes' authentication and per-operation quota declarations at
  startup before external resources. Remove fixed Alembic-head coupling from
  readiness. Align username/new-password OpenAPI constraints with actual input
  validation and actionable bilingual errors, keeping existing-password input
  separate from new-password policy.
- Align multi-input method parameters on separate lines and indent docstring
  prose one level inside the quotes. Use conservative autopep8 layout
  with Ruff lint so formatting preserves this style. Complete class ownership
  for user provisioning and keep tool caches outside copied project sources.
- Split HTTP and authorization modules by real business ownership. Use named
  business services and stateless PostgreSQL repositories, remove SQL from
  endpoints, and move batched role/user read composition into their services.
  Replace nested command callbacks with sequential transaction blocks sharing
  an explicit audit lifetime. Clarify cross-layer naming and existing-project
  style preservation without adding pass-through layers.
- Adopt explicit business filenames for services (`*_service.py`) and
  database-grouped repositories (`repositories/postgres/*_repository.py`) and
  models (`models/postgres/`). Version-one endpoints are under
  `api/v1/endpoints/` and assembled by `api/v1/router.py`. Existing projects
  keep their architecture unless the owner requests a reorganization.
- Require clear Chinese function docstrings with parameter and return/yield
  descriptions. Document application callables and their actual transaction,
  authorization and resource boundaries; preserve existing API and schema behavior.

## [0.7.0] - 2026-09-21

- Made one standalone PostgreSQL and one shared standalone Redis the explicit
  new-project default. The example limiter URL is now optional; cluster modes,
  read/write splitting, and separate backends are requested extensions, with
  existing project topology preserved and no mandatory cluster-choice prompt.
- Added configurable Redis standalone, Sentinel, and native Cluster clients,
  independent discovery/data authentication and TLS, complete limiter connection
  inheritance, bounded pools, and no ambiguous-write replay. Sessions now use
  per-user same-slot records and indexes; CAPTCHA scripts declare every key and
  quotas distribute across slots. Only deploying the new session code to an
  existing application requires re-login; updating the Skill alone does not.
  Changed quota keys start fresh windows once on deployment. Added disposable
  real topology tests and a task-routed configuration guide; infrastructure
  remains operator-owned.
- Focused the Skill on code conventions and correctness. Shortened capacity
  guidance, removed the default rolling-release procedure, and scoped verification
  to changed code. Production sizing, cluster drills, log platforms, and rollout
  choices no longer act as ordinary coding prerequisites. Existing runtime
  safeguards and tests are retained.
- Clarified the operations handoff: when a PostgreSQL cluster is requested, use
  one supplied writable endpoint; operations owns replication, promotion, and endpoint failover.
  Read/write splitting requires an explicit need and deployment design, with
  primary authorization reads preserved behind proxies. Scoped Redis delivery
  and topology validation to application integration with supplied infrastructure.
- Added a 20-second client database-command deadline and bounded transaction-free
  checkout probe to cover silent network stalls. Timed-out connections retire
  locally without waiting for network cleanup; database-boundary timeouts return
  safe `503001`, while unrelated application errors retain their normal meaning.
  Business SQL is not replayed; commit timeouts require state reconciliation.
  The deadline is per command, not an overall request or failover guarantee.
- Moved runtime stdout delivery to a bounded per-process background writer with
  safe immutable JSON snapshots, loss counters, and a bounded shutdown drain;
  database audit transactions remain separate. Added deterministic slow-sink
  verification rather than treating successful log output as proof of isolation.
- Added mutually exclusive count/duration read-load modes, bounded latency
  sampling, and separate successful throughput reporting. Documented warm-up,
  concurrency steps, sustained runs, and resource observations without requiring
  a monitoring platform or claiming availability from load results.
- Added task-routed capacity and availability guidance, bounded PostgreSQL/Redis
  pool settings and database timeouts, writable-primary readiness, and precise
  database-unavailability responses without automatic replay of business writes.
- Released authentication read connections before later admission/business work
  and kept password-hash concurrency slots occupied until native work ends,
  including caller cancellation, to preserve small-pool and CPU bounds.
- Added bounded GET load tooling and independent app-process integration checks
  for shared sessions, revocation, and quotas. Load or single-node test success
  does not claim production failover support.
- Clarified that responsibility-based directories are an optional greenfield
  default. Existing projects retain their framework and layout, including when
  adding an empty business module; broad reorganization requires explicit scope.
- Organized the runnable asset by responsibility, with business modules inside
  API, core, database, dependencies, models, repositories, schemas, and services.
  Moved translation resources and the offline password command to their owned
  directories, and separated business-audit types, model, and writer.
- Added task-routed project-layout guidance that permits direct simple reads
  and in-service ORM writes without forwarding layers or empty scaffolding.
  Updated current imports, file links, and command documentation.
- The PostgreSQL schema and published `0001` through `0004` revisions remain
  unchanged; this release requires no new Alembic migration.

## [0.6.2] - 2026-09-21

- Added task-routed reuse and abstraction guidance: share rules that must change
  together, keep simple one-use code inline, and retain meaningful security,
  transaction, cleanup, and framework boundaries.
- Consolidated repeated RBAC response projections and user-administration policy,
  and removed redundant forwarding functions and unused admission parameters.
  Public route contracts and the database schema remain unchanged.
- Shared admitted credential verification and repeated test setup while keeping
  per-business admission, fresh test identities/modules, and listener cleanup.
- Fixed embedded migration logging ownership so a combined integration/unit run
  neither disables application logs nor re-enables suppressed dependency logs.
- Clarified in the Chinese overview that public CAPTCHA challenges do not bind
  to IP; trusted IP still selects their issuance rate-limit subject.

## [0.6.1] - 2026-09-20

- Kept anonymous login and registration CAPTCHA challenges deliberately
  independent of the issuing IP so VPN and mobile-network changes do not make
  a displayed challenge unusable. Each challenge remains scene-bound,
  five-minute, and single-use; issuance and submission keep their independent
  trusted-IP rate limits.
- Authenticated routes now validate the JWT and Redis active JTI, then inspect
  an existing operation-and-user window without incrementing it. An exhausted
  window returns `429` before PostgreSQL; open windows are charged only after
  the current PostgreSQL identity and Token version are confirmed. Stale
  identities therefore do not consume the legitimate user's quota, while an
  active stolen Token cannot keep reaching PostgreSQL after exhaustion. A
  database-rejected stale JTI is removed on a best-effort basis; current-Token
  logout remains Redis-only.
- Limited OpenAPI `429` responses to routes that actually enforce a quota, and
  added ordering, stale-Token cleanup, cross-IP CAPTCHA, and contract tests.
- Reduced the always-loaded `SKILL.md` entrypoint and moved detailed rules to
  task-specific references. Automatic discovery now targets projects that
  explicitly adopt this PostgreSQL/Redis/local-password authorization baseline;
  i18n implementation files and tests are linked directly from the references.
- Added an installed-Skill `VERSION` source, a staged and rollback-capable
  update tool, reproducible Python 3.12/Linux CI constraints, and wheel-content
  validation. Release readiness now distinguishes unchecked plans from recorded
  evidence instead of treating a heading as proof that a release was completed.
- CI now recursively checks the complete dependency closure selected by the
  project and test roots on CPython 3.12/Linux, including `uvloop` selected by
  `uvicorn[standard]`; any selected dependency without an exact pin fails.
- Documented the mandatory independent `JWT_SECRET` and
  `RATE_LIMIT_HMAC_KEY`; packaged third-party notices are now verified in the
  built wheel.
- Changed the configurable Access Token default from 3,600 seconds to 86,400
  seconds (24 hours). This improves ordinary login continuity but lengthens the
  replay window for a stolen Token whose JTI remains active, so adopters must
  shorten it for high-risk or administrative surfaces; Redis JTI revocation,
  logout, password rotation, disablement, and administrator revocation remain
  available to invalidate it early.

## [0.6.0] - 2026-09-20

- Added request-local API internationalization for every client-facing runtime
  response message and safe validation detail. The baseline now ships complete
  `zh-CN` and `en` catalogs, defaults to Chinese, negotiates a bounded standard
  `Accept-Language` value, and returns canonical `Content-Language` plus
  `Vary: Accept-Language`. Stable HTTP/business codes, response data, request
  IDs, logs, audit fields, and internal reason codes are not translated. A
  specific `q=0` exclusion overrides parent ranges and wildcards; safe `422`
  field hints never reflect extra or nested mapping keys; and even an unhandled
  `500` retains both language headers.

- **BREAKING:** Administrator password reset is now a project-wide choice.
  `direct` is the default and immediately stores the administrator-supplied
  value as the user's permanent password; optional `temporary` requires one
  formal-password completion before login can issue a Token. Project generation
  must explain and ask about both modes, while API callers cannot switch modes
  per request. `AdminPasswordResetRequest.temporary_password` is renamed to
  `new_password`. Both paths keep CAPTCHA, exact capability, strict-lower target,
  Token revocation, atomic account-security audit, and secret redaction. The
  existing `users.must_change_password` column supports both, so no migration or
  table change is required. A project upgrading from `v0.5.1` that intentionally
  wants the old mandatory-temporary-reset behavior must explicitly set
  `ADMIN_PASSWORD_RESET_MODE=temporary`.

## [0.5.1] - 2026-09-19

- Corrected login and registration admission order: the public-IP business
  quota runs before CAPTCHA consumption, then CAPTCHA is consumed before any
  password check, user creation, or Token issuance. A rate-limit denial does
  not consume a CAPTCHA, while every accepted invalid-CAPTCHA attempt still
  spends the login or registration quota.
- Made authenticated route quotas fail closed when an operation is missing
  from the explicit immutable policy map. Administrator session revocation now
  uses the management-change quota instead of the ordinary-write quota.
- Moved user/role visibility, exact username filtering, soft-delete filtering,
  pagination, and totals into bounded PostgreSQL queries. User management
  responses now include `user_name`, and hidden peers or higher users remain
  indistinguishable from nonexistent targets.
- Added `Cache-Control: no-store` to the current-session response and added
  separate `/health/live` and dependency-aware `/health/ready` probes. The
  readiness probe requires the single expected Alembic head and global
  `rbac_state` row, then checks both Redis targets with `PING` and a Lua
  write/read/delete round trip over random five-second keys. It uses bounded
  timeouts and exposes only overall readiness, never connection details, keys,
  component states, or internal exceptions.
- Compressed the main Skill entrypoint and added an opt-in Chinese architecture
  overview while preserving on-demand routing to detailed references. Archived
  the [v0.4.0 design discussion](docs/history/v0.4.0/DESIGN_REVIEW.zh-CN.md) so
  it cannot be mistaken for current behavior.
- Hardened CI with full-SHA action pins, Ruff formatting, dependency auditing,
  stricter release validation, and route-policy coverage checks. The official
  verification environment is Python 3.12, PostgreSQL 17, and Redis 7.
- Resolved dependency-audit findings by requiring `pytest>=9.0.3,<10` with the
  compatible `pytest-asyncio>=1.4,<2` line, and upgrading CI to `pip>=26.2`
  before dependency installation and audit.
- This release changes no database table or migration. The four migrations
  published in `v0.5.0` remain immutable.

## [0.5.0] - 2026-09-13

- **BREAKING:** New projects now use required, non-reusable
  `user_name` only. Public registration starts enabled through a persistent,
  super-admin-only server switch; administrator creation remains available when
  public registration is closed. Both paths grant only `user`. The baseline
  requires five distinct one-attempt graphical-CAPTCHA scenes for login,
  registration, administrator user creation/reset, and self password change;
  it does not bundle email/SMS delivery or a self-service forgot-password API.
- **BREAKING:** Replaced global and cross-business Token Bucket
  quotas with per-business Redis atomic fixed windows. Unauthenticated login,
  registration, temporary-password completion and public CAPTCHA issuance use
  trusted IP plus business; authenticated work (including its CAPTCHA) uses
  immutable user ID plus business.
  There is no submitted-username quota or global site budget. CAPTCHA issuance
  defaults to 10 per scene and subject per five minutes. Limits remain
  configurable and must be shown to the project owner before generation.
- **BREAKING:** Removed online super-admin transfer, ordinary
  self logout-all, and the separate `can_delegate` switch and APIs. A guarded,
  audited offline SQL handover replaces online transfer. Ordinary logout revokes
  only its current Token; authorized administrators can revoke a strictly lower
  user's sessions. A project-chosen concurrent-login limit evicts the oldest
  active login on successful issuance; Redis records login times, not devices.
  Grants remain bounded by the grantor's own effective permissions.
- Kept optional country and proxy guidance behind explicit product selection;
  neither opens anonymous ordinary business reads or a global quota. Updated
  release validation and the `v0.5.0` checklist to enforce the simplified
  baseline while keeping the published `v0.4.0` record intact.
- **BREAKING:** Store local Argon2id password state directly on
  `users` with nullable `password_hash` and `password_changed_at`, non-null
  `must_change_password=false`, and the existing `token_version`. Remove the
  separate `user_password_credentials` table and credential-episode versions.
  User soft deletion clears the hash and restoration never revives it. Committed
  password-change counts derive from successful account-security audit events,
  not a second mutable counter. The reference asset is for fresh projects; no
  in-place database migration from the `v0.4.0` asset is provided.
- Corrected CAPTCHA rejection limits for malformed parsed requests, preserved
  the old challenge if image rendering fails during refresh, and fixed
  PostgreSQL downgrade ordering with nonempty data. Added an asset setup guide
  and verified the full PostgreSQL 17 and Redis test suites.

## [0.4.0] - 2026-09-13

- **BREAKING:** Greenfield services must first choose whether `users` stores
  `email`, `user_name`, or both, then separately settle per-flow requiredness,
  login input, normalization, uniqueness, cross-field ambiguity, and
  post-deletion reuse before modeling users. Existing services preserve their
  contract by default. JWT `sub` and the offline
  first-super-admin bootstrap now identify users only by immutable `users.id`;
  the bootstrap parameter is `super_admin_user_id`.
- **BREAKING:** The default Access Token claim contract is now exactly `sub`,
  `jti`, `iat`, `exp`, and `token_type`. `iss` and `aud` are an optional pair:
  before enabling them for a new project, the Skill explains in plain language
  that they reduce cross-service Token confusion but add signer/verifier
  configuration, then requires explicit user consent. No reply is not consent.
  Existing projects that already configure both keep them by default. The Redis
  active-JTI namespace no longer depends on the optional public issuer claim.
- Added centrally configured, two-layer HTTP rate limiting with one atomic Redis
  decision for all buckets applying to an event. The runnable asset covers the
  early global/trusted-IP gate, authenticated read and write classes,
  administration writes, `super_admin` transfer, and logout-all. Denials use
  HTTP `429`/`429001` plus `Retry-After`; an unavailable or malformed limiter
  fails closed as `503001`. Redis keys use purpose-bound HMAC fingerprints and
  never expose raw IPs, account names, user IDs, Tokens, or JTI values. CI and
  the development stack now exercise this state in a dedicated Redis separate
  from the active-JTI service. `APP_ENVIRONMENT` is now required and has no code
  default, so omission cannot silently select `development`. Disabling the
  limiter is rejected outside an explicitly named local or test environment,
  preventing deployed registration, login, temporary-reset, and
  password-reauthentication paths from bypassing `IdentityAbuseFlow` through
  configuration.
- Added reusable username/password login and registration abuse defense, plus an
  optional email/SMS verification service that is disabled by default. The only
  hard login-admission limits are IP, IP plus normalized account, and global
  traffic. Login failures update an atomic, expiring private risk signal; the
  count never denies a request by itself or prevents correct credentials from
  being checked. CAPTCHA, email/SMS codes, and MFA are added only after an
  explicit product choice. When code verification is selected, codes are
  generated with `secrets`, bound to purpose/channel/target, stored only as HMAC
  digests, expire after five minutes, allow at most five wrong attempts, replace
  older active challenges, and can be consumed only once. Provider and public
  login/registration route integration remain product-owned adapter points.
  Before generating a selected control, the Skill shows every applicable default
  and asks the user to accept all values or list changes; silence is not
  acceptance, and production-wide/provider capacities still require
  deployment-specific review. The optional per-target send policy is named
  `verification_target_average`: it begins with five sends and continuously
  refills at an average of five per 24 hours, rather than resetting by calendar
  day or enforcing a hard maximum over every arbitrary 24-hour interval.
- Added the complete local-password baseline that the earlier abuse primitives
  were missing: Argon2id hashing outside the event loop, soft-deleted credential
  episodes, public registration/login, self password change, strictly
  lower-target administrator reset, one-time temporary reset completion, and an
  offline sole-`super_admin` recovery command. Password rotations increment
  `users.token_version` and commit with append-only account-security evidence.
  Authentication uses one short-lived Access Token, requires login again after
  expiry, and introduces no per-Token PostgreSQL table. The Skill now
  asks one compact set of product questions about identity/login input,
  registration, verified recovery proof, simultaneous devices, and enrollment
  of existing accounts while keeping cryptographic and transaction details as
  fixed defaults. Release validation now inspects the Python route, settings,
  Argon2, model, operator, and Alembic structures instead of accepting a set of
  documentation files as proof that this baseline is complete. Credential
  episode versions continue above the user's historical maximum even when only
  tombstones remain; direct service calls cannot reuse the current or temporary
  password as the replacement; and infrastructure failures are not mislabeled
  as denied account-security decisions.
- Public self-registration is now opt-in through
  `PUBLIC_REGISTRATION_ENABLED=false`: when disabled, its route is not registered
  and does not appear in OpenAPI; enabling it preserves the protected `POST`
  flow and mandatory lowest-role assignment.
- **BREAKING:** Each user is limited to 10 live role bindings, including the
  mandatory `user` and any `super_admin` assignment. Disabled-role bindings still
  count; tombstoned history does not. The service validates the complete final
  set under the global guard, bootstrap and `super_admin` transfer apply the same
  rule, and PostgreSQL serializes and rejects direct or concurrent over-limit
  writes. The fresh baseline now installs this database guard in `0001`, removes
  the unnecessary follow-up compatibility revision, and leaves
  `0004_password_auth` as the sole migration head.
- **BREAKING:** Ordinary administrators can now list or view only live users and
  roles with strictly lower authority, while `super_admin` can read every live
  entry; hidden details are indistinguishable from missing resources. Role and
  user list hydration now uses batch queries whose SELECT count does not grow
  with page size. User responses separate `assigned_role_ids` from
  `effective_role_ids` and effective authority: disabled roles remain assigned
  and count toward the limit but grant no current authority. Administrative
  writes now check capability first (`403001`), then conceal self, peer, higher,
  protected, unknown, and hidden requested-role targets uniformly as `404001`;
  `403001` remains the result for a visible target that fails delegation or
  affected-authority policy. Internal bind/unbind service entry points now reject
  unknown operation values before opening a transaction instead of treating a
  misspelling as the opposite operation.
- **BREAKING:** Authentication startup now rejects public example placeholders
  and obviously weak JWT secrets. Incoming Bearer Tokens and generated Access
  Tokens are both limited to 4096 UTF-8 bytes. Added
  `POST /api/v1/auth/logout-all`, which increments `users.token_version` so all
  Tokens previously issued to the account fail subsequent authentication; it
  does not bulk-delete their Redis records.
- **BREAKING:** Removed the unused `roles:permissions:update` and
  `system_owner:transfer` permission keys. Public API responses and OpenAPI now
  use `super_admin` terminology without exposing `is_super_admin` or application-level
  ownership language. The implementation-only role flag is now consistently
  named `is_super_admin`, including ORM, SQL, constraints, indexes, and tests.
  The legacy `owner` role key is no longer reserved or interpreted by the
  system; it is available as an ordinary custom-role key without special
  authority.
- **BREAKING:** Every mutable row that may be removed at runtime now uses soft
  deletion, including users, custom roles, business entities, and RBAC unbinds.
  RBAC joins are non-sequentially identified relation
  episodes with partial live-pair uniqueness; unbind tombstones the live episode,
  rebind inserts a new one, parent deletion tombstones its live relations in the
  same transaction, and restore never revives old privileges or Redis JTI state.
  System roles and the fixed permission catalog expose no runtime deletion
  command. This contract applies to every lifecycle path the product exposes;
  the bundled asset directly implements custom-role deletion and the two RBAC
  unbind paths, while user, permission-catalog, and business-entity lifecycle
  remain explicit product adaptation points.
- Clarified that audit rows remain append-only without a soft-delete path and
  reject runtime update, delete, and truncate. The singleton
  `rbac_state(scope='global')` is never deleted or truncated. Physical purge is
  restricted to separately controlled, eligible non-audit tombstones; destructive
  audit retention requires a separately approved product and legal exception.
- Preserved the original HTTP `403`, `404`, or `409` authorization result when a
  denied-audit write itself fails, while still logging the audit-storage failure.
- Made PostgreSQL migration/runtime-role separation an initialization-time,
  optional production-hardening decision. Recommend separate roles when
  professional operations support can manage them, but do not block small or
  learning projects; PostgreSQL owner or superuser SQL can bypass application
  soft deletion and remains outside the application guarantee.
- Added an optional, progressively loaded country/region catalog contract and
  PostgreSQL implementation guide. It uses the alpha-2 code as a natural key,
  keeps shared calling codes as strings, separates inactive and soft-deleted
  states, defines atomic imports that never infer deletion or restoration, and
  exposes only active read APIs by default. Added a read-only UTF-8 CSV validator
  with exact approved-code-set comparison and focused tests. Formal imports with
  any non-empty `flag_url` now require an explicit allowlist of approved ASCII DNS
  hostnames; `--structure-only` remains non-authoritative and reports
  `membership_checked=false`. Release validation rejects bundled CSV/TSV country
  data and likely country/flag media assets. No third-party country dataset is
  redistributed without documented provenance and permission.
- Added a separate, progressively loaded business-audit module and reusable
  PostgreSQL asset. It provides an explicit per-action catalog and state
  allowlists, `succeeded`/`failed`/`denied` outcome semantics, append-only
  database controls, caller-owned atomic success writes, safe post-rollback
  failure recording, retention/access guidance, and focused unit and PostgreSQL
  tests without broadening `rbac_audit_events`. The asset also rejects
  recognizable email and network values, supports durable outer-transaction
  savepoint evidence, and blocks direct update, delete, and truncate. Operational
  guidance covers read access, export, retention, partitioning, legal hold,
  alerts, backup, and recovery. The proposed
  `business_audit_delivery_outbox` table and its worker, lease, retry, and
  dead-letter design were removed because external audit delivery is not part
  of this Skill's baseline.
- Added progressively loaded operational-logging and durable-audit modules. The
  runnable asset now emits safe one-line JSON request events with request-ID
  correlation and defensive redaction, validates bounded audit snapshots, records
  trusted source and schema version, and enforces append-only RBAC audit rows with
  PostgreSQL constraints and an update/delete trigger.
- **BREAKING:** Added one four-field JSON response envelope with real HTTP
  statuses, six-digit integer business codes, mandatory server-generated
  request IDs in both body and header, and simple `items`/`page`/`page_size`/
  `total` pagination. The runnable asset now applies it to success, domain,
  validation, framework, and unexpected-error responses.
- **BREAKING:** Replaced strong role ETag/`If-Match` handling with body
  `expected_version`, accepted only as a strict JSON integer and checked against
  `roles.version` after authoritative locks and the complete authorization
  decision. Authorized stale writes now return HTTP `409` with business code
  `409002`, avoiding both a version oracle and an invalid strong ETag over
  envelopes whose `request_id` changes per request.
- Renamed the RBAC global guard and administration audit internals from ambiguous
  authorization naming to `rbac_state`, `RbacState`, `rbac_audit_events`, and
  `RbacAuditEvent`. Because the Skill has no adopters yet, the initial revisions
  now create and use the final names directly without compatibility migrations.
- Replaced the Python first-super-admin bootstrap entry point with a supplied
  PostgreSQL transaction script. The intended account must already exist with
  `user`, and the user personally runs the guarded, audited binding against the
  target database; the script never creates an identity or silently promotes
  the first registrant.
- Made UUIDv4 a supported identifier profile rather than a universal mandate.
  New projects without an established strategy now prefer registered business
  prefixes plus CSPRNG uppercase suffixes sized by lifetime namespace volume;
  the published PostgreSQL asset remains on its compatible UUIDv4 profile.
- Standardized authentication guidance on one minimal Access Token with a
  configurable 3600-second default. Implementers must tell users to review the
  lifetime against product risk and login experience.
- Simplified per-Token revocation to a required Redis active-JTI gate followed by
  the existing PostgreSQL user-status, user-version, and RBAC reload. The target
  design adds no individual Token database record or per-request Token-record
  query.
- Required Redis registration before issuance returns a Token, exact
  `sub`/type/`iat`/`exp`/user-version binding, fail-closed outage behavior, and
  confirmed compare-and-delete logout. Documented in-flight request and Redis
  failover limits prevent overstating revocation guarantees.

## [0.3.0] - 2026-09-07

- **BREAKING:** Replaced public `/rbac` routes and non-GET/POST administration
  methods with neutral `/api/v1/permissions`, `/api/v1/roles`, `/api/v1/users`,
  and `/api/v1/system` resource and action routes. Public OpenAPI metadata and
  error codes no longer reveal the internal authorization mechanism.
- Added the thirteen-route minimum permission, role-lifecycle, permission-binding,
  and user-role administration contract with strict capability checks and strong
  ETag/`If-Match` preconditions on shared-role changes.
- Added immutable `super_admin`, `admin`, and `user` system roles, mandatory
  transactional `user` assignment for new identities, custom-role soft deletion,
  restricted administrator authority, and an atomic offline first-super-admin
  bootstrap workflow.
- Added migration and database guards for legacy multi-holder upgrades, exactly
  one `super_admin` after assignment changes, and the reserved legacy `owner`
  role key. Role mutation bodies and ETags now come from one locked snapshot,
  and denied privileged route gates are audited.

## [0.2.0] - 2026-09-06

- **BREAKING:** Reworked authorization into a single-project RBAC baseline built on users,
  user-role assignments, and one global authorization state. Access tokens now
  carry only the minimal identity and protocol claims. This replaces the prior
  table, API route, JWT, and locking contracts and is not an in-place upgrade
  from `v0.1.0`.
- Added optional, progressively loaded proxy availability references covering
  forced proxy routing, safe error mapping, Redis latest-result caching, list
  hydration, a five-worker frontend batch flow, and controlled routing tests.
- Added Simplified Chinese mirrors for the repository documentation and
  bilingual GitHub issue and pull-request guidance.

## [0.1.0] - 2026-09-05

- Prepared the standalone Skill for public preview distribution.
- Added XTN ownership, upstream attribution, third-party notices, repository
  governance, security reporting, and automated validation.
- Rejected empty, public-placeholder, and shorter-than-32-byte JWT secrets in the
  included PostgreSQL RBAC asset.
