# Plan — EXP-001: Exposure Stage 1 defensive patch-planning service

## Scope

Done when:

- **DW1 (directed):** A Stage 1 HTTP service runs from a submitted Docker image, uses only synthetic reset data, and exposes the complete Stage 1 API and error contract; no later-stage material, organizer kit writes, external product material, organizer tests, publishing, integration, or runtime outbound network is introduced.
- **DW2 (directed):** The service implements the Stage 1 state rules for teams, deployments, scans, releases, advisories, exploit flags, exposures, changes, plans, risk/summary, tokens, days, versions, ranges, authorization, and idempotent retries.
- **DW3 (directed):** State and completed idempotent responses survive an ungraceful container restart, and `GET /_test/export` / `POST /_test/import` round-trip all required state with invalid imports atomic.
- **DW4 (directed):** Up to 50 in-flight requests remain serialized where state decisions must be atomic, with deterministic results for retries, duplicate writes, plans, token rotation, and concurrent reads/writes.
- **DW5 (directed):** Independent tests exercise the observable HTTP contract, edge cases, persistence/restart, concurrency, and state transfer without importing service internals or using organizer tests.
- **DW6 (directed):** `stage-1/Dockerfile` builds the service and `stage-1/RUN.md` documents a no-manual-setup build/start/check command using `PORT`; the operator can run the official isolated Docker checks after this stage.

The requirements above are anchored to the manager-provided Stage 1 specification (§§1–14) and the local kickoff contract at `kickoff-stage-1.txt:1-5`. The Stage 1 specification is authoritative for exact request/response JSON, status codes, validation bounds, and reset-document shape.

## Out of scope

- Any stage after Stage 1, non-synthetic product schemas or APIs, scanner/vulnerability/exploit detection, fleet execution, installation, notifications, UI, publishing, integration, or changes to the organizer kit.
- A caller-facing endpoint for quarter loss; loss is a semantic invariant of the plan/exposure behavior in Stage 1 §11, not an additional API.
- Performance machinery beyond the stated 50-request / 1-second service contract and the durable transaction/concurrency guarantees required to meet it.

## Findings

- **F1 — specification-first implementation is required.** At the measured tip `84aecab` on `exposure-entry`, `git ls-files` is empty and `result/` contains only `.git`; there is no current function, caller, callee, test, language convention, or storage layer to preserve. The kickoff explicitly describes this as a “fresh empty repository” (`kickoff-stage-1.txt:3`). The plan therefore defines the first architecture and its independent proof obligations instead of modifying an existing behavior.
- **F2 — deliverables belong below `stage-1/`, while the plan belongs at the repository root.** The kickoff requires the complete service, Dockerfile, RUN.md, and source in `stage-1/` (`kickoff-stage-1.txt:3`); the manager’s handoff permits/preferes root `PLAN.md` so that `stage-1/` remains the deliverable folder. No other repository path is needed.
- **F3 — no repository planning convention exists.** No tracked README, build manifest, tests, or plan file exists at `84aecab`; the stable plan shape is therefore the mandated `Scope / Out of scope / Findings / Decisions / Units / Final gate / Unverified` form (`evidence/mandates/plan-author.md:30-38`).
- **F4 — durability must be a pre-response property, not shutdown cleanup.** The Stage 1 specification requires every sent response to remain true after a restart that gives the process no chance to shut down (§2), and retries must still replay after restart (§12). The plan makes each mutating response conditional on a committed durable transaction before bytes are sent.
- **F5 — request ordering is externally observable.** The Stage 1 specification fixes the first-failure order as token, permission, path IDs, body, idempotency key, stale day, then needed state (§4). A shared request pipeline is required; endpoint-local validation that changes this order would violate the contract.
- **F6 — the plan policy can be deterministic without inventing a new product policy.** Stage 1 §14 supplies a complete starting policy. The plan adopts that policy as the implementation baseline, including exposure-weight ranking, ID tie-breaks, oldest qualifying released version, and one upgrade per deployment/package; it does not attempt to optimize quarter loss beyond the required contract.

## Decisions

- **D1 — directed:** Implement Stage 1 only, from the synthetic-data specification, with the organizer kit read-only and no external product material, later-stage material, organizer tests, publishing, integration, external network, human questions, or permission requests. Evidence: `kickoff-stage-1.txt:1-5` and the manager’s complete Stage 1 handoff.
- **D2 — directed:** Put the committed plan at `result/PLAN.md`; put all implementation, tests, `Dockerfile`, and `RUN.md` below `result/stage-1/`. Evidence: `kickoff-stage-1.txt:3` plus the manager’s handoff.
- **D3 — recommended:** Use Python 3 standard library (`http.server`/`ThreadingHTTPServer`, `sqlite3`, `unittest`, and standard HTTP client tools) with no third-party runtime dependency. This minimizes build-time assumptions, keeps runtime networking unnecessary, and supplies SQLite durability and a real HTTP test surface. If Code Author selects an equivalent implementation language, it must preserve every observable contract and the unit boundaries below; no language choice may weaken the final gate.
- **D4 — recommended:** Use one SQLite database file (and its journal/WAL sidecars) under the service’s writable working directory as the durable source of truth, with a process-wide write mutex, explicit transactions, `synchronous=FULL`, and a commit that returns before any mutating response bytes are sent. Do not acknowledge a response before the commit has completed; preserve the database and sidecars on the restart mount. This fixes the durability mode rather than leaving it to implementation preference and directly satisfies F4.
- **D5 — recommended:** Store canonical reset data plus stable caller identities, every current and historical token as a tombstone, token rotations, caller-owned idempotency records, accepted releases, advisories, exploit flags, scans, deployment changes, plans, exposures, and completed responses; maintain open/closed exposure records transactionally rather than deriving historical fix-by dates from current advisory or deployment values. This preserves token ownership/history across export/import and “fix-by is set when the exposure opens and never changes” while allowing current-day exploited/overdue/risk projections.
- **D6 — recommended:** Make the HTTP tests black-box: start the service as a subprocess, reset through `/_test/reset`, issue requests over HTTP, and assert only status, JSON, persistence, and restart behavior. Tests may use a test-only port and temporary database path; they must not import implementation modules or use organizer tests.
- **D7 — recommended:** Implement the Stage 1 §14 starting policy exactly, with deterministic candidate construction and sorting. A future policy improvement is not part of this ticket; correctness means rules 3–4 of Stage 1 §1 always hold, and the starting policy gives a reproducible baseline for tests.
- **D8 — assumed and settled for planning:** The full reset-document schema and exact messages are taken from the complete Stage 1 specification held by the manager. The visible local kickoff references that specification but does not copy its body (`kickoff-stage-1.txt:1`); Code Author must use the handoff/spec as the source of truth and must not invent missing reset fields or text. If the authoritative spec and any copied handoff differ, the authoritative Stage 1 spec wins and the discrepancy is reported before implementation proceeds.
- **D9 — recommended:** Make the resource-limit proof reproducible with a deterministic maximum-volume reset fixture and the exact Stage 1 budgets: first `/health` within 60 seconds of process start; ordinary API requests within 1 second; `POST /_test/reset` and `POST /_test/import` within 10 seconds. Record the measured maximum latency for each class; a test passes only when the applicable bound holds.
- **D10 — recommended:** Make the export signature verifiable by a fixed build-time/service verification key that is identical in every service instance and fresh container built for Stage 1, is available to the importer without reading the export, and is never included in the exported document. The canonical payload plus signature lets a fresh importer accept an export from the same service build while rejecting mutated, unsigned, wrong-key, or foreign documents.

## Units

### U1 — Runtime skeleton, durable state, and strict primitives

**Owner:** Code Author. **Downstream review:** Code Reviewer.

**Changes:** Create the `stage-1/` service entrypoint, configuration from `PORT`, writable database location, readiness/`GET /health`, SQLite schema/serialization, transaction wrapper, write mutex, JSON response/error helpers, and validators for objects/no unknown fields, IDs, package names, integers, days, versions, ranges, windows, criticality, severities, likelihood, slots, limits, and idempotency keys. Keep `stage-1/Dockerfile`, `stage-1/RUN.md`, and tests out of this unit except for the minimum boot path.

**Proves:** The process starts without manual setup, returns a healthy response once ready, accepts only the documented primitive forms, rejects malformed/unknown fields as `422 validation_failed`, compares versions numerically (`1.10.0` newer than `1.9.0`), validates range ordering, and does not read its own clock or require runtime network access.

**Invariant:** A committed state has a valid schema and canonical JSON values; every request either observes a consistent committed snapshot or is rejected without mutation; no successful response is sent before its transaction is durable.

**Edge cases to retain:** Empty package lists are valid where the spec permits them; empty/unknown object fields are not silently ignored; day zero is valid; leading-zero version components and malformed IDs/names are rejected; `/_test/reset` can establish an empty releases/advisories/scans/plans state with accepted day zero.

### U2 — Common caller, ordering, idempotency, and day pipeline

**Owner:** Code Author. **Depends on:** U1. **Downstream review:** Code Reviewer.

**Changes:** Add Bearer token lookup and caller-role/team authorization, path-ID lookup, strict body parsing, required `Idempotency-Key` handling for all seven mutating endpoint families, stable caller-owned key records, token-rotation identity continuity, stale-day checks, and the exact first-failure pipeline from Stage 1 §4. Persist the original status/body/path/body fingerprint and stable caller identity for completed keys, including refusal responses; never make key ownership depend on only the currently active token.

**Proves:** Missing/unknown tokens produce `401 unauthenticated`; known but disallowed callers produce `403 forbidden`; another team’s deployment is `404 not_found` to a team; malformed bodies/unknown fields/invalid keys produce the specified `422`; same caller/key/body/path replays the exact first status/body; same key with another body/path produces `409 idempotency_key_reuse`; retries are recognized before stale-time checks; old tokens become unknown after rotation while the caller retains its key history; highest accepted day rises only on the specified `200`/`201` responses and lower days otherwise produce `409 stale_time` with no mutation.

**Invariant:** For a caller, an idempotency key identifies one path/body outcome forever across token rotation and restart; a refusal is as replayable as a success; no failed request advances state or accepted day.

**Edge cases to retain:** Two concurrent identical keys yield one committed outcome and replay it; a concurrent different body on the same key yields reuse; a replay of an old-day request returns its original outcome; permission failure precedes path/body/idempotency/stale/state checks; after token rotation, the old token is unknown but the caller’s old key still replays and the old token remains permanently unavailable for future assignment.

### U3 — Reset, token rotation, feed writes, and advisory reads

**Owner:** Code Author. **Depends on:** U1–U2. **Downstream review:** Code Reviewer.

**Changes:** Implement strict `POST /_test/reset`; `POST /tokens`; `POST /releases`; `POST /advisories`; `POST /advisories/{advisory_id}/exploited`; and ops-only `GET /advisories/{advisory_id}`. Enforce uniqueness, release existence/package creation, range/severity/likelihood bounds, one-time exploit flagging, role-specific token replacement, and the exact response shapes/statuses from §§4–7. Ensure reset atomically replaces all state and restores accepted day zero per the spec.

**Proves:** Reset accepts only the authoritative reset document and changes nothing on invalid input; new tokens are unique and never echoed; duplicate release/advisory/exploit operations return their specified conflict; advisories may precede releases; exploit state appears in later exposure/summary calculations; feed/team/scanner/ops permissions are exact.

**Invariant:** A release, advisory, exploit flag, token, or reset is all-or-nothing and idempotent under its key; advisory ranges and publication/exploit days remain immutable after acceptance except for the single allowed exploit transition.

**Edge cases to retain:** Tokens that any caller currently holds or has held cannot be reused; unknown team is `404`; duplicate IDs and duplicate versions are conflicts rather than overwrites; `ranges` has 1–10 entries; exploit retry through the same key replays, while a new key receives `already_exploited`.

### U4 — Deployment scans, changes, and team/ops deployment reads

**Owner:** Code Author. **Depends on:** U1–U3. **Downstream review:** Code Reviewer.

**Changes:** Implement scanner-only `POST /deployments/{deployment_id}/scans`, team/ops `GET /deployments/{deployment_id}`, and ops-only `POST /deployments/{deployment_id}/changes`. Persist the latest scan package set in package order, scan day, and deployment change history/current values. Reject duplicate packages and unreleased package/version pairs; apply changes from their day onward to record values and plan/weight calculations without modifying already-open exposure fix-by days.

**Proves:** A scan replaces the complete running set, including replacing it with empty; a package/version cannot be reported before release; team reads are limited to their own deployment; ops reads all; change requests require `day` and at least one allowed field; packages are returned in package order and `last_scan_day` is null before the first scan.

**Invariant:** The deployment’s current package set changes only through an accepted scan (or the specified plan-execution semantics, which this service does not perform); deployment criticality/windows changes do not rewrite an existing exposure’s opened day or fix-by day.

**Edge cases to retain:** A change and scan at the same accepted day use the request order defined by the serialized pipeline; empty scan packages close all package exposures; repeated scan/change requests replay through idempotency and do not create extra transitions.

### U5 — Exposure lifecycle, pagination, and risk summary

**Owner:** Code Author. **Depends on:** U3–U4. **Downstream review:** Code Reviewer.

**Changes:** Add transactional exposure opening/closing triggered by advisory publication and scan state, plus ops/team `GET /exposures` and ops `GET /summary`. Store each exposure episode’s deployment/advisory/package/version/opened day/fix-by and closure; calculate current `exploited`, `overdue`, and weight projections from the advisory and deployment values valid at the requested/highest accepted day. Implement deployment/advisory ordering, optional deployment filter, `limit`, and `after` cursor validation and `has_more`.

**Proves:** An exposure opens exactly while the running version lies in an advisory range; it opens through either publication or scan, closes on the first day the condition stops, and a later re-open is a new episode; fix-by offsets are 7/30/90/180 by severity and never move; exploited/overdue flags and summary counts/risk match the exact formulas; visibility and pagination are exact.

**Invariant:** Open exposure identity is one deployment/advisory episode; historical version/opened/fix-by fields do not change after opening; current output contains only open episodes and is ordered deterministically; summary is the sum over exactly those open episodes at highest accepted day.

**Edge cases to retain:** Publication after a scan opens an exposure without another scan; a scan after publication opens it; a scan to a safe version closes it; a later vulnerable scan creates a new `opened_day`/fix-by; exploited-day equal to the summary day counts as exploited; overdue is strictly `highest_day > fix_by`; unknown deployment/filter and malformed cursors follow the required status/order.

### U6 — Deterministic plans

**Owner:** Code Author. **Depends on:** U2, U4, U5. **Downstream review:** Code Reviewer.

**Changes:** Implement ops-only `POST /plans`, one plan per day, slots bounds, plan persistence, and the Stage 1 §14 starting policy. Build candidates from open exposures on deployments whose windows contain plan day and for which a released version newer than the running version can close the advisory; rank by weight descending, then deployment ID, then advisory ID; choose the oldest released qualifying version outside every range of that advisory; enforce at most `slots` upgrades and at most one upgrade per deployment/package. Return the exact 201 plan shape and do not mutate deployment package state.

**Proves:** Plans never upgrade a deployment outside its window, never select a non-release or non-newer version, never exceed slots or duplicate deployment/package upgrades, and never add an upgrade that cannot close the ranked advisory. A plan uses deployment values effective on its day, one day has one plan, `slots=0` is valid, and fewer-than-slots behavior satisfies the “only when no further allowed exposure-closing upgrade exists” rule. Ties and version choices are stable across runs/restarts.

**Invariant:** A persisted plan is an immutable answer for its day and request key; asking for it does not change what any deployment runs or close an exposure; the same committed state and request produces byte-equivalent JSON after restart.

**Edge cases to retain:** Multiple advisories on one package compete for one deployment/package slot; a candidate version can close one advisory but not another; no eligible upgrade returns an empty plan; duplicate day through a new key is `already_planned`; a replay through the original key returns the original response before duplicate-day/stale checks.

### U7 — Export/import, restart recovery, and concurrent safety proof

**Owner:** Code Author. **Depends on:** U1–U6. **Downstream review:** Code Reviewer.

**Changes:** Implement unauthenticated `GET /_test/export` and `POST /_test/import`. Export all reset teams/deployments, stable caller identities, current tokens, every historical token tombstone, token rotations, releases, advisories, scans, changes, new tokens, exposure episodes, plans, highest accepted day, and completed idempotency responses (including their caller ownership) in a versioned service-owned JSON envelope. The envelope must contain a canonical payload, a format/version marker, and a service-owned HMAC/signature over that canonical payload using the fixed build-time/service verification key from D10; the key is identical in every fresh importer instance and is never included in the export. A fresh container verifies the marker, schema, signature, and all cross-record invariants before atomic replacement. A semantically valid hand-crafted, mutated, missing-signature, or wrong-key document is foreign and returns `422 validation_failed` without changing state. Add controlled shutdown/restart hooks only as needed by tests, not as a production API.

**Proves:** Export from service instance A → fresh service/container instance B built with the same fixed verification key → import yields the same subsequent HTTP behavior, including old idempotency responses, stable caller ownership, accepted day, exposure history/current projections, plans, current tokens, historical token tombstones, and summary; malformed/foreign/partial/mutated/unsigned/wrong-key imports return `422 validation_failed` with the prior state untouched; a test receives a mutating response, kills the process immediately without graceful shutdown, restarts with the same database and journal/WAL sidecars, and verifies the response replay and side effect; 50 concurrent in-flight requests cannot create duplicate releases/advisories/plans/tokens or split a single idempotency outcome.

**Invariant:** State transfer is signature-checked, atomic, and behavior-preserving; every externally visible committed response has one durable serialization before it is sent; concurrent requests are linearizable at the transaction boundary and do not violate uniqueness, day monotonicity, authorization, token-history, or exposure invariants.

**Edge cases to retain:** Import with a valid signed document while concurrent reads are in flight yields either the old or new complete snapshot, never a mixture; a valid-looking foreign or payload-mutated document is rejected; invalid import cannot advance day; abrupt process termination immediately after a response cannot leave a half-written database or a response whose replay is missing; a previously held token remains `token_taken` after export/import.

### U8 — Independent test suite and delivery files

**Owner:** Code Author. **Depends on:** U1–U7. **Downstream review:** Code Reviewer.

**Changes:** Add black-box tests under `stage-1/tests/`, a `stage-1/Dockerfile`, and `stage-1/RUN.md`. Tests must launch the service over HTTP and seed only through the documented reset endpoint; use synthetic fixtures that cover the maximum relevant cardinalities in focused cases without relying on organizer assets. Document build, start, health check, test invocation, `PORT`, writable state location, and the no-runtime-network assumption.

**Proves:** The test suite independently covers the full endpoint/auth/error matrix, numeric version/range behavior, exposure lifecycle/fix-by/risk, plan policy, idempotent success/refusal/reuse/restart, caller/token history, signed export/import atomicity across fresh same-build instances, concurrent requests, and Docker start/health. A deterministic maximum-volume fixture exercises the specified 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, and 180-day range; first health is within 60 seconds, ordinary API requests are within 1 second, and `POST /_test/reset` plus `POST /_test/import` are each within 10 seconds. `Dockerfile` builds successfully and a container started with `-e PORT=<port>` serves `/health` and the API without manual setup or outbound access.

**Invariant:** The submitted artifact is self-contained under `stage-1/`; tests assert public behavior rather than implementation details; the documented commands reproduce the same service the final Docker image runs.

**Edge cases to retain:** Test subprocesses always terminate; ports and temporary state are isolated; tests do not assume a pre-existing database, wall clock, network, organizer test files, or another agent’s process.

## Final gate

The Code Author should run these bounded checks from `result/` and record their actual results for the manager; this plan does not claim any check has passed:

1. `python -m unittest discover -s stage-1/tests -v` — all independent HTTP tests pass, including restart-after-kill, concurrency, token-history, signed import/export, and maximum-volume latency cases.
2. `python -m compileall -q stage-1` — all Python source compiles with no generated artifact required for runtime.
3. `docker build -t exposure-stage-1 stage-1` — the image builds from the submitted `stage-1/Dockerfile`.
4. Follow `stage-1/RUN.md` to start a container with `-e PORT=<free-port>` and its documented mapping; `/health` returns the ready response, and a synthetic reset plus representative feed/scan/plan/summary flow returns the specified HTTP behavior.
5. A bounded restart probe receives a mutating response, kills the process/container immediately without graceful shutdown, and restarts with the same persistent database plus journal/WAL sidecars; it then verifies the exact prior response through idempotency replay and verifies the committed release/advisory/token/exposure/plan/summary state remains true.
6. A bounded 50-request probe verifies no duplicate side effects and no contract violations under concurrent identical and distinct requests.
7. A deterministic maximum-volume probe loads exactly the Stage 1 limit fixture (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages/deployment, and 180 days), records time from process start to first healthy response and each exercised API response, and passes only if health is at most 60 seconds, ordinary API requests are at most 1 second, and `POST /_test/reset` plus `POST /_test/import` are at most 10 seconds.

The operator’s official isolated Docker checks are outside this planner’s execution scope, as directed by `kickoff-stage-1.txt:5`.

## Unverified

- **No existing behavior was available to verify.** The measured checkout is empty at `84aecab`; there is no function/caller/callee or existing test to cite beyond the empty-tree finding in `kickoff-stage-1.txt:3`. The implementation must therefore be reviewed against the full Stage 1 specification, not against a prior code path.
- **Exact reset-document field text and exact error-message text were not reproduced in the local checkout.** The kickoff points to the authoritative spec (`kickoff-stage-1.txt:1`), and the manager supplied the complete Stage 1 requirements across the handoff messages. Code Author must use that authoritative spec for exact validation and messages; any ambiguity must be surfaced to the manager before coding rather than guessed.
- **Container base-image availability and host Docker behavior were not tested by the planner.** The final gate settles this by building the submitted image and starting it with `PORT`; runtime behavior must not depend on outbound networking.
- **Performance at the maximum data volume was not measured.** The final gate now names an exact deterministic fixture and explicit 60-second startup / 1-second per-request thresholds; no performance claim is made until that gate is run.
- **Plan review is still pending.** Plan Reviewer must review this committed version against DW1–DW6 and U1–U8; Code Author and Code Reviewer are downstream seats named above. Any accepted finding gets a new committed plan version before implementation uses it.
