# Changelog

All notable changes to AegisMesh are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows semver (pre-1.0: breaking
changes bump MINOR). Numbers in parentheses are merged pull requests.

## [Unreleased]

### Added

- Console: a filtered list or a group offers two files, the visits that match and
  "Everything these visitors did", each with its own count and file name.
- Console: a visit in which the client changed says so in its title, marks the place in the
  drawing and the steps, and gives each part its own pace and reading. A visit that
  contains a campaign's steps says so, apart from being part of one.
- Console: the digest's count of visits that read as automated opens the list with that many
  visits. The other readings are counted beside it.
- Console: revoking a key says before the click how many other keys still work, and offers
  to disable the account. New keys can last 7 days.
- Console: an event shows how the client called itself, its prompt and its tool arguments.
- **Files for other people's tools** (ADR-0033): a filtered export offers the matching
  visits (`include=visits`, as before) or every event of their visitors
  (`include=visitors`), and its scope says which. File names carry scope and window
  from fixed words, and address files say whose first and last seen they hold.
- An export plan reads each event once for all formats: about 0.8 s instead of 1.4 s for the
  seven days of the large demo history. The demo history is made three times faster.
- One severity for every correlation rule, in the catalogue, the console, notices and
  every file. `signals_by_severity` in the overview.
- A visit in which the kind of client changed says that its reading is mixed, and lists
  its parts with their own pace and reading. `contained_campaigns` names campaigns whose
  steps a visit made without being a member.
- Cases count events and signals apart (`visitor_events`, `tool_signals`), in the text report too.
- Revoking a key answers how many keys of the account still work (`active_keys_left`),
  and `/me/keys` has `active_keys`.
- The audit trail says what changed in a case, and why a sign-in failed and with which
  stored key. A posture notice says what its check says now (`check_status`). An address
  that never came is answered with the time since when it did not (`not_seen_since`).
- `GET /api/v1/export/plan`: what each address or event file would hold, how large it
  is and whether it fits, before the click (ADR-0032). Window exports take the filters
  `severity`, `reading`, `rule` and `group` of the visit list.
- One figure of visitors per window (`visitors`, `window_visitors`) in the overview,
  the digest, the source list and the visit groups, completed from the visitor memory,
  with the period it covers. Contacts from this machine and private addresses are
  marked and counted.
- `GET /api/v1/investigations/{id}/deletion`: which copies of evidence exist nowhere
  else, which were found again and which could not be confirmed.
- A case shows its visit with its reading and the visitor's earlier visits, and what to
  check next. Lists of visits and addresses carry the open cases (`cases`).
- A campaign counts for each value how many visits and sources have it (`shared`); a
  visit names the planted credentials and instructions it sent back, by id.
- Audit records are read with a `label` in plain words. The record of a deleted case
  names its origin, dates, status, priority and severity.

- **Visitor memory** (ADR-0031): the console remembers a bounded summary of every
  address, so it can say whether one was here before when its events have left the
  analysis sample, the index or the stored evidence. `/sources?scope=remembered`
  lists all of them and `/sources/{source}` opens one without indexed events;
  sources, sessions, visit groups, the overview, the digest and the inbox say
  `first_time`, `before` or `unknown`, and `seen=` filters sources and sessions;
  `/campaigns` lists campaigns only the memory shows. Every response states since when the memory is
  complete. New setting `console.visitor_memory_days` (default: as
  `storage.retention.max_age_days`; `-1` turns it off and deletes it).
- Console: visits and sources say "First visit since Dec 18" or "Seen before, first on
  Dec 20, 5 visits", with a drawing of when, and filter by it. "All remembered" lists
  every address the console remembers, and one whose events are gone still has a page.
  Nothing is said where the memory cannot tell.
- Console: "Begin here" on the Field; the addresses of one group as a file; which
  planted credential a visit used; which open case an address is already in; what to do
  next in a case.
- Console: the export menu says how many events or addresses a file will hold, how large
  it is, what is left out and which format does not fit, before the click. Filtered
  lists of visits can be exported.
- Console: deleting a case asks the server first which of its events exist nowhere else.
- Console: filter visits by severity, reading or what they did, sort sources by
  severity, events, last seen or decoy tool calls, and reach all of them. Every
  group under "Worth a look" opens its full list.
- Console: address and SIEM files from a campaign, a source, a case or the
  window, saying what the file covers and leaves out.
- Console: a short summary of a case or a digest to hand to someone else, with
  the operator's own conclusion first.
- Console: a visit shows the visitor's other visits and the open cases that hold
  it. A case shows which events are kept, only in memory, gone or altered, and
  can be archived, restored and deleted for good.
- Console: "Was anything real reached?" on the Field and in the Guide: AegisMesh
  cannot tell, and where to look. "This machine" and "Private network" beside
  such addresses.
- Dev mock: contract round 11 (`mock-truth.mjs`), `--round11 off`,
  `--readable short`.
- `GET /api/v1/visit-groups`: the window's visits grouped by what they did, with
  visitors, visits and examples, computed on the server over the whole analysis
  sample. The digest carries the same numbers.
- `/sessions` filters `severity`, `reading`, `rule` and `group`; `/sources`
  `sort`, `cursor`, `total` and `by_severity`; `window_coverage` on overview,
  digest, sessions, sources and visit groups; `visitor_events` and
  `tool_signals`; `other_visits` and `cases` on a session.
- Event and indicator exports for a whole campaign (`campaign=<id>`).
- Investigations keep a verified copy of every attached event, so a case no
  longer loses its evidence to index eviction, retention or a restart
  (ADR-0029). The API says for each event whether it is kept, only in the index,
  gone or altered, and why. Reports and exports of a case use the copies.
  Cases from before this change recover what is still stored at the next start.
  New setting `console.case_evidence_max_bytes` (256 MiB per tenant; `-1` keeps
  no copies). Copies outlive `storage.retention`. With evidence encryption on,
  nothing is copied.
- Investigations can be archived, restored and, once archived, permanently
  deleted. Deleting, and detaching the last copy of an event, need the new
  high-risk permission `investigations.delete`, which only `admin` has by
  default; the permission catalogue is now version 2. Both are written to the
  audit trail before anything is removed.
- Evidence encryption accepts age's post-quantum keys (`age1pq1...`), which
  `age-keygen` makes by default since age 1.4.0 and AegisMesh refused until now.
  X25519 configurations and existing evidence work unchanged; readers take both
  kinds of `--identity` together, so a directory written under an old and a new
  key stays readable. Existing segments are not re-encrypted. Post-quantum
  records are larger (1663 bytes added to each event instead of 204) and need
  `storage.max_file_bytes` of at least 8192. See docs/evidence-encryption.md and
  the ADR-0016 amendment.

- Hardening round 9 (ADR-0028): a loopback stress harness (`make stress`,
  build tag `stress`, not part of `make test`, records numbers only);
  per-source and global connection caps on every sensor
  (`max_connections`, `max_connections_per_source`); a reserved high-value
  lane in the event bus with drops counted by class
  (`aegismesh_bus_dropped_total`, admin status, console `bus.dropped_by_class`);
  a remote-LLM fallback budget (`llm.max_concurrent_calls`,
  `per_source_per_minute`, `per_source_burst`, `cache_entries`,
  `cache_ttl_seconds`); a free-disk watermark (`storage.min_free_bytes`,
  default 256 MiB) that fails readiness and sheds ordinary events; an
  optional byte cap (`storage.retention.max_bytes`, off by default);
  optional bounded high-value fsync (`storage.sync_high_value`); a
  persistent SSH host key at `<data_dir>/ssh_host_ed25519_key` with an
  `ssh.ephemeral_host_key` opt-out; observe-only rules PRB-001 (dotfile /
  secret-file probing), TRV-001 (path traversal) and DRP-001
  (download-and-execute shapes); MCP `Mcp-Session-Id` and protocol version
  negotiation among the three claimed revisions.

- Console, round 8: a notification bell (unread count, day-grouped panel,
  mark read, live from `/notifications/stream`, one optional notice for
  critical items) and an Inbox (`#/inbox`, `g y`) with kind, severity and
  unread filters; notification settings per kind. The investigation is a
  workspace: status, priority, assignee, origin, evidence grouped by source,
  notes and changes in one feed with a plain-text preview; the list filters
  by status and assignee and can be set to open with your own cases. "Open an
  investigation" from a campaign or a session.
- Dev mock: contract r8 (`mock-notify.mjs`, `mock-workspace.mjs`),
  `--round8 off`, `/__mock/notify`.
- Console in-app notifications (ADR-0027): a per-tenant inbox derived from
  indexed evidence and console state, with no egress —
  `critical_observation`, `honeytoken_replay`, `agent_canary`,
  `new_campaign`, `posture_attention`, `account_security` (affected principal
  only) and `assignment`. Text comes from fixed templates (rule ids, counts,
  validated source keys and sensor ids only). 10-minute grouping, 20 new
  items per observation minute and 60 per wall minute with an overflow item,
  2,000-item ring, a persisted high-water mark so restarts neither duplicate
  nor resurrect items, per-principal read state and preferences, and
  `GET /api/v1/notifications/stream`. Audit actions `notification.read`,
  `notification.preferences`.
- Investigation workspace: `origin`, `assignee` (validated against tenant
  principals holding `investigations.read`; `investigation.assign` audit),
  a bounded activity log, a computed `summary`, list filters `status` and
  `assignee`, per-item `event_count` and `max_severity`;
  `POST /api/v1/campaigns/{id}/investigation` and
  `POST /api/v1/sessions/{id}/investigation` with bounded round-robin
  evidence and a templated first note; `GET /api/v1/investigations/assignees`;
  campaign detail `event_ids_sample`. Investigation snapshot schema v2 (legacy
  files migrate in memory and are rewritten on the next change).

- Console, round 7: one humanised relative time ("10 min ago", "yesterday
  14:03", then the date), organisation on every print and on the digest,
  posture acceptance following the server's
  `acceptable`/`acceptable_reason`, "Synthetic" on seeded events, grouped
  identical recommendations. Scale: paged lists append instead of redrawing
  and stop at 2,000 rows, a campaign's table folds beyond 14 lanes or steps,
  "+N" sensor chips, large changes as multiples. The first screen's module
  graph is preloaded in full; `screen:<route>` User Timing measures.
- Dev mock: `--scale large` (~50k events, 640 sources, 47 sensors, 36
  playbooks, 6,000 audit records), `--posture-acceptable off`.

- Console: permission-driven navigation and actions (from `/me.permissions`).
  Roles in Administration: built-in and custom roles, holders, risk summary;
  a role page with the permission matrix, live can/cannot summary, the
  dependency rules with a fix, a diff before saving, duplicate built-ins,
  typed delete. Account role picker lists custom roles; Profile lists your
  permissions. Settings edit in place where the server allows (reason
  required, file value shown, revert, server answer after save), an
  explanation when editing is off, a change history. Organisation name in
  the top bar; sign-in banner on sign-in and once per session. Posture:
  accept risk with a reason and an end date (≤180 days), its own group and
  count. Audit: grouped action filter, settings changes as from → to.
- Dev mock: contract r6 (`mock-roles.mjs`), `--round6 off`,
  `--settings-editing off`.
- Console permissions and custom roles (ADR-0026): an 18-id permission
  catalogue (`/api/v1/permissions`) behind every route, built-in roles pinned
  to their previous access, custom roles for managed accounts
  (`/api/v1/admin/roles`, accounts store v2 with v1 migration and backup),
  `/me` `permissions` and `role_name`, `builtin`/`in_use` guards, a last-admin
  guard across roles and 403 `exceeds_own_permissions` against escalation.
- `console.settings_editing: console` (default `off`): audited, reasoned
  overrides of an allowlist of console settings in a state-dir overlay, live
  where possible, with history; 409 `editing_disabled`/`not_editable`
  otherwise. New file fields `key_max_days`, `key_default_days`,
  `sign_in_banner`, `organization_name`, `default_window`; `/meta` shows the
  banner and organization name. `aegismesh demo` enables editing.
- Posture: accepted risk with reason and ≤180-day expiry
  (`/api/v1/posture/{check_id}/accept`, `accepted` status and count, CLI reads
  it read-only), checks POS-020..022, `settings` system component, audit
  actions `role.*`, `settings.update|revert`, `posture.accept|unaccept`.

- Console: Settings (`g ,`, account menu, palette). Your account: profile and
  what your role allows, preferences (UTC or local time, default window,
  density, theme, reduce motion; saved to the account or this browser,
  optimistic with rollback), your sessions, API keys shown once. Admins:
  accounts (configured, single sign-on, managed), account detail, every
  session, read-only effective settings, audit export, system health. One
  confirmation dialog with typed match; older servers get a plain state.
- Dev mock: contract r5 (`mock-accounts.mjs`), `--round5 off`, `--fail-prefs`.
- Console accounts and access (ADR-0025): managed person/service accounts with
  `amk_` API keys (SHA-256 stored, shown once, 1..365-day expiry, revocable),
  `/api/v1/me` with preferences, sessions and own keys, `/api/v1/admin/accounts`
  and `/admin/sessions` with `last_admin`/`not_managed` guards, read-only
  `/admin/settings` with value provenance, bounded `/admin/audit/export`
  (JSONL/CSV, formula-neutralised), `/api/v1/system` component status, stable
  principal ids, a seen-OIDC-identity directory and POS-019 break-glass check.
- `console.session_idle_seconds` (default 1800, 0 disables) ends inactive sessions.
- `aegismesh accounts list|disable|enable|key revoke --state-dir DIR`: offline,
  audited break-glass for managed accounts.

- Console: Campaigns list and detail (the shared route and each visit on the
  same steps, basis, stages, automation mix, caveats), the actor profile on
  sessions as a checklist of signals present or not observed, and a Posture
  review with what needs attention first; all degrade to an "older server"
  state on 404.
- Console: `g m`, `g p`, `g u`; shortcut sheet generated from the navigation;
  per-screen tab titles; print stylesheet for the session story and campaign
  detail.
- Hedged session actor profiles with ten always-listed signals; campaigns that
  group sessions from at least two sources by an exact eight-step redacted
  shape fingerprint; `campaigns` CLI and `/api/v1/campaigns[/{id}]` (ADR-0024).
- Posture review POS-001..018 over a secret-free config snapshot and the
  retained sample: `posture --config` and `/api/v1/posture`. Advisory only.
- Documented digest 503 conditions and why `open_investigations` can be null.

- Bounded synthetic MCP workspaces with exact in-memory lookup tools,
  per-connection sequences, observe-only MCP-001..003 and a multi-step demo.
- Local CEF/RFC5424/OTLP-JSON/ECS event files and audited analyst attachments;
  OTLP is format only, with no exporter or new network egress.
- On-demand Markdown/JSON digest, value-free configured decoy/honeytoken APIs,
  static rule descriptions/guidance/observe-only flags, overview index occupancy
  and catalog titles/severities, event/session links and retained-source gap histograms.

- Tenant-scoped source sessions with capped timelines/phases, cadence and explicit
  automation observations; catalog framework relation counts, including zeros.
- Analyst STIX 2.1/CSV/TXT indicator and Markdown observation-report attachments,
  audited before download; local `export indicators` with verified reads and
  golden tests. Bounded snapshots, conservative confidence and no new egress.

- `init --profile ai-decoy`: static synthetic Ollama, OpenAI-compatible,
  LiteLLM and vLLM HTTP shapes with deployment variation and two fake markers;
  no model, provider fallback or management backend.
- Strict bounded `honeytokens` configuration, redaction before preview,
  `honeytoken new`, and observe-only LLM-001..004, HT-001 and AGT-001 findings.
- Opt-in COR-005..008 cadence, AI enumeration, memory-only credential
  distinctness and cross-sensor replay observations, with validated thresholds.
- Editorial framework references in the rule catalog, CLI and rules API;
  pinned mapping table, synthetic benign/attack-shaped corpus, and an expanded
  loopback-only demo. See ADR-0021 and `docs/ai-threat-detection.md`.

### Changed

- Console: one number of visitors for a window on every page. A figure that does not
  cover its whole window carries its start date. This machine and private networks are
  listed apart from the visitors.
- Console: "signals" are only what AegisMesh writes; what a reading looks for are
  "signs". A visit counts its events and those signals apart.
- Console: the chosen window is kept from page to page. Signing in as somebody else no
  longer opens the page the person before was on.
- Console: at most six reads at once, and the server's "busy", "too large" and "too many
  requests" become sentences with what to do next.
- Dev mock: `--round12 off` and `--memory` (`mock-memory.mjs`, `mock-trust.mjs`).
- Console: visits, cases, planted bait, decoy tool calls and protocols instead of
  sessions, investigations, honeytokens, canary invocations and surfaces.
  Addresses, permissions and API names are unchanged. "Session" now only means a
  signed-in browser. Sources are listed by severity first.
- Console: event counts are what visitors did; signals the rules wrote are
  counted apart. A figure that covers less than its window says from when.
- Landing page: thirteen signals, the readings as they are now, new captures.
- Each investigation is stored in its own file, so a note no longer rewrites
  every case (180 ms → 8 ms with 1,000 cases on the test machine). Limits are now
  1,000 active and 2,000 archived cases.
- Exports and reports of an investigation cover every attached event that is kept
  or indexed, not only those among the newest 8,192.
- The notification that counts alerts above the inbox rate says what happened,
  for example "172 more planted-credential alerts in 10 minutes", and carries
  `"overflow": true`.
- `indexed_events` in a case summary counts events in the index and
  `missing_events` those that cannot be read at all; they no longer add up to the
  attached events (the new `kept_events`, `indexed_only_events`, `gone_events` and
  `altered_events` do).
- `filippo.io/age` v1.3.2 → v1.4.0; no new module.
- POS-018 and `doctor` report evidence encrypted to a classic X25519 key as
  information, with what to do, instead of `ok`.
- Console and site redesigned (round 10; see docs/design-system.md). One
  drawing, a visit as a track across the decoys, on the Field (the renamed
  Overview), campaigns, sessions and table rows. A green and off-white
  palette, light first with a pine-green dark theme; yellow only behind words
  someone outside wrote. The B612 typeface (two files, BSD-3-Clause text) is
  embedded and served as `font/woff2`; see docs/license-policy.md.
- Console navigation: no sidebar. Five areas in a top bar (Watch, Visitors,
  Cases, Decoys, System), the pages of an area on a second row, a tab bar on
  phones. Theme and row density moved to the account menu. Addresses,
  permissions and shortcuts are unchanged.
- Console screens: each title states the answer instead of the screen's name;
  standing notices and hints moved into an "About this data" panel; on wide
  screens Sessions, Events, Investigations, Recommendations and the Inbox
  open the chosen row beside the list.
- Console settings: ten pages instead of eighteen. Related sections share a
  page and every old address still opens its section.
- Console: when the node is losing, or has lost, events (low disk, full
  queue), a line says so over every screen, and Node shows where each loss
  happened. The dev mock shows each state with `--loss`.
- Landing page (`site/index.html`) rebuilt around one synthetic visit from
  `demo --console --seed small`, with inline drawings and one console capture,
  in light and dark. No script and nothing from another host; the vendored
  tasteskill kit CSS is gone.
- Console motion (round 9): one token system for durations, curves,
  distances and press scales; press feedback on every pressable; menus, tips
  and the bell's panel grow from their button (160ms in, 100ms out);
  hover only on fine pointers; route changes shorter and never swallow
  clicks; the toast stack slides; skeletons never flash. Reduced motion
  (OS or "Always reduce") now keeps short fades and drops all travel,
  through identical rules enforced by `webtest/motion.test.mjs`.
- Mock: `--worst on` serves worst-case display text for break-ui passes.
- After an append, sessions are regrouped only for the source keys whose
  events changed (byte-identical to a full recompute, proven by a randomized
  equivalence test); see docs/performance/2026-11-27.
- Brand: the shield mark is replaced by a net closed around a lure, with the
  name in B612 Bold drawn as outlines, a scheme-aware favicon and files in
  `site/assets/brand/`.

### Fixed

- Console: the SIEM file of a group promised every event of its visitors and held only the
  visits that matched. "Automated" counted 314 visits and opened a list of all of them.
- Console: an address that never came was said to have aged out. Now: "8.8.8.8 was not seen
  since Dec 18".
- Console: the short summary, the notice after opening a case and the list of cases counted
  signals as events. A signal had "No finding" beside it although its rule has a severity.
- Console: text typed in the short summary was lost when it was closed. Closing an event
  opened from the drawing moved the focus far down the page. On phones the "This machine"
  mark covered the address. A notice asked for attention after its check had recovered.
- Console: deleting a case asked for the word "delete", which does not guard against
  deleting the wrong one. It asks for the title.
- Console: a ninth page that follows events was told "unavailable" and tried again within
  seconds. It now says which limit was reached and waits minutes.
- Console: the first-run tour covered the headline, and Return did nothing in it. The
  steps of a visit had no numbers on a phone. "Fix first" listed findings with nothing to
  fix.
- The digest, visits and exports looked at the newest 8,192 events and the overview at
  the whole index, so the same week had two sizes.
- An address file for 7 days left out most addresses without saying so.
- A campaign said "not performed" of visits that had skipped an earlier step.
- A slow reader could hold an export place, or a request slot, and keep other tenants
  waiting; so could slow request bodies without a sign-in.
- An answer that took long to compute could lose its connection, because its 15 seconds
  counted from the arrival of the request.
- A folded notice named ten minutes of the clock instead of the time of its events, and
  its count was not what its link showed.
- Undecided addresses in an address file came in random order.
- An export plan gave the time it was finished as the time of its counts.
- COR-008 (decoy credential presented after contact with another sensor) was
  missed when the earlier contact reached the correlation engine after the
  replay. Event time decides now, not the order of arrival.
- Console UI tests: the dev mock listens on a port the system picks
  (`--port 0`). Test files drew ports at random, and a collision left CI waiting
  until its time limit.
- Console: the Field, the digest and the planted-bait page gave different numbers
  for the same visits, and the Field changed after navigating. The grouping is
  now the server's.
- Console: detaching an event from a case skipped the confirmation if its copy
  was stored after the page opened, so an administrator could destroy the only
  copy with one click. Deleting a case, saving a role, accepting a risk and
  "sign out all other sessions" now also read the current state first.
- Console: "Changes since you were here" is kept per account, so two people
  sharing a browser no longer share it.
- Credential-stuffing visits no longer read as a person, one visit no longer
  shows two median gaps, and a steady pace is not claimed where it was not
  measured (ADR-0030).
- A proposed blocklist can no longer contain this host or a private network.
- POS-006 clears when its advice is followed in the console, and POS-017 no
  longer advises keeping less evidence.
- Events that arrive with an old timestamp no longer make the console index walk
  its whole list under the write lock.
- One observation over 64 KiB no longer prevents a session or investigation report;
  it is left out of the recommendations and counted.
- Fleet hub: a forwarded event that could not fit a segment, once encryption
  overhead is counted, is refused as invalid. It used to fail its whole batch
  as `unavailable`, which the node then retried. It takes a small
  `storage.max_file_bytes` to reach this.
- Console: the Sources and Campaigns titles give the server's totals, not the
  number of rows returned.
- Console: the Field and the Digest no longer compare with an earlier window
  the index or the scan limit holds only partly, including in the digest's
  Markdown.
- Console: the correlation engine is no longer counted or drawn as a decoy.
- Go 1.27.5: fixes five standard-library vulnerabilities that `govulncheck`
  reports as reachable (GO-2026-7037, -7038, -7049, -7051 and -7052, in
  `net/http` and `encoding/json`). Toolchain and builder image only.
- Console: a right-to-left override in evidence is drawn as a token
  instead of applied (it made `txt.exe` read `exe.txt`); evidence is
  bidi-isolated; a long account name no longer widens the top bar.
- Console: phone cards lead with the row's identity.
- Console audit pass: one severity mark (also for "no finding" and
  correlation-rule "Signal"), one table time format (relative with absolute
  UTC), one duration and number formatter, sortable headers on tables whose
  rows are all loaded, wide tables scroll in place instead of widening the
  page, failed screens keep their heading and offer a next step (older
  server, missing object), layout-matched skeletons, 40px+ targets at phone
  widths, print always light, and a token contrast test.

- Release SBOM generation for targets other than the build host. The generator
  was started with `go run` under the target's `GOOS`/`GOARCH`, so it was
  cross-compiled and could not execute; the tag-triggered release workflow
  failed at the first cross-platform SBOM and published nothing. The generator
  is now built for the host and run with the target's build constraints.
- Bounded invalid Bearer authentication attempts, security headers on hub
  capacity rejection, and audit-before-disclosure for raw event detail reads;
  see `docs/security-review-2026-11.md` for scope and failing-first tests.
- Shared SSE observation encoding and per-origin overview name resolution,
  measured locally with an accepting hub; no capacity/throughput claim.

- Provider-shaped random honeytokens use unbiased crypto/rand selection; the
  checked-in AI-decoy template rejects unreplaced placeholders. No offline
  guarantee against a provider-side random collision is claimed.
- Generic version/metrics/SSE paths no longer establish AI surface families.
  COR-005 now includes sub-second bursts and documents zero-gap caveats.
- Expanded dense AI rule/config literals and named helpers for readability.

### Compatibility

- **SIEM rules will see correlation signals with a severity.** COR-001..COR-008 were
  exported as none (CEF 0, syslog 6, OTLP 9, ECS 0). They now have: COR-008 critical (CEF 10,
  syslog 2, OTLP 21); COR-001 high (7, 3, 17); COR-003 and COR-007 medium (4, 4, 13);
  COR-002, COR-004, COR-005 and COR-006 low (1, 5, 9). A rule that alerts on severity will
  fire on them, beside the event that caused the signal. To keep the old behaviour, leave
  out what has `cat=correlation_signal` in CEF or the same classification in the other formats.
- Visits, addresses and cases whose highest severity came from a signal are now higher,
  also remembered ones, so severity filters and address files made with them can hold more.
  A visit with only COR rules is low or more instead of none. `aegismesh rules` shows and emits
  `severity` for signals.
- `sessions_consistent_with_automation` in the digest counts the visits read as
  `likely_automated`, as the filter does, so it is lower: 244 instead of 314 in the demo's day. The
  digest and the report have a section "How the visits read" instead of the one on
  automation.
- `DELETE /me/keys/{id}` and `/admin/accounts/{id}/keys/{id}` answer 200 with a body, not 204.
- Export files have other names. The address CSV has a new last column
  `seen_times_cover`. `X-AegisMesh-Indicators-From-Memory` keeps its meaning; the new
  `-Only-Remembered` is the number the screens show. Scope texts and STIX descriptions are
  worded differently, so STIX ids of the same content differ from those of older files.
- `investigation.update` and `session.login_failed` have a `detail` in the audit trail.
- **Any console request can answer 429 or 503 with `Retry-After`**, not only downloads:
  open requests, downloads and waiting answers now have shares per tenant and per
  principal. Scripts should wait and try again.
- One principal can hold 8 live event streams and 8 notification streams instead of all
  16 of each. A ninth browser tab of the same person gets 429 and no live updates.
- Exports hold up to 16,384 events and 64 MiB instead of 8,192 and 2 MiB. A file above
  that is refused with 413 `export_too_large`, not 503. The same limits hold for
  `aegismesh export`, `digest`, `campaigns` and `posture`.
- A 7-day address file has many more addresses, because remembered ones are included.
  Scripts should read `X-AegisMesh-Complete`.
- Session, campaign and digest counts cover up to 16,384 events, so they are higher on a busy
  node. Campaign steps are matched by what was done, so their counts can change too.
- A key made for the own account can no longer last longer than the credential in use
  (409 `key_outlives_yours`). Existing keys keep their dates.
- Folded inbox notices are one per rule, not one per kind. Titles and summaries of
  notices are worded differently; `kind` values are the same. Stored notices stay.
- Rule descriptions, guidance and recommendation texts are worded differently, in the
  API and in `aegismesh rules` and `recommend`; a recommendation has four next steps
  instead of three. Ids and schemas are the same.
- Nothing stored changes its format, and no setting is new. Audit records written before
  stay valid; the detail of `investigation.delete` has more parts after the known ones.
- **The console state directory now holds visitor addresses** (ADR-0031) for up to
  `storage.retention.max_age_days` after their last event, also when their evidence was
  deleted earlier by count or size. Treat its backups like evidence, or set
  `console.visitor_memory_days: -1`. The first start builds the memory from the stored
  evidence; what retention already deleted stays unknown, and the API says since when
  it is complete. A hub does not read forwarded evidence back, so there it is
  complete from the first start with this version. With `storage.encryption` nothing is written, and turning
  encryption on deletes an existing memory at the next start.
- **Posture:** POS-017 has a new title and is no longer in attention because the
  sample is full; an acceptance of it has no effect any more. It is in attention when
  the visitor memory cannot be read, saved or deleted.
- **Inbox:** `new_campaign` is not raised for a campaign older than the sample, and
  is raised for one whose first address left the sample.
- `GET /sources/{source}` and `/campaigns/{id}` answer 200 with `figures_from: "memory"`
  where they answered 404 for what the memory still knows; source cursors from before the
  upgrade are refused. An older binary ignores the `visitors` directories and refuses
  a configuration with `visitor_memory_days`.
- **Actor readings change for existing evidence** (ADR-0030). `likely_human`
  needs a second human-like signal; COR-005 and COR-007 count as automation;
  `regular_cadence` is present only when the whole visit is steady; a rejected
  `HEAD` retried as `GET` and a 404 followed by another 404 no longer count as
  corrections. `actor.signals` has three more entries (13) and `actor.basis` is
  new. `automation.evidence` can hold `credential_stuffing`, so the digest can
  count more sessions as consistent with automation.
- **Pace figures** (`cadence`, `gap_ms`, source `inter_arrival`) no longer count
  the tool's own correlation signals. `gap_ms` is null on signals.
- **CEF export:** the signature ID and name are now the most severe rule and its
  title instead of the classification and the summary, which moved to `cat` and
  stays in `msg`. `src` or `c6a2`, `dpt`, `app`, `proto`, `act` and
  `deviceExternalId` are new. `cs1`..`cs4` are unchanged.
- **ECS export:** the mapping version is `aegismesh.ecs/v2`. It only adds fields.
- **Indicator exports** leave out addresses that are not globally reachable, and
  now include real IPv6 visitors, which were skipped because sensors store them
  in brackets. CSV has three more columns at the end; TXT has more comment lines.
- **Audit:** export records name the campaign or window as target; a window
  export used to have an empty target.
- **Digest:** without `evidence.read` the new `visit_groups` holds counts only.
  Nothing the digest returned before named a source or a visit, and nothing
  was removed.
- **Posture:** POS-006 counts managed people who can sign in and can turn `ok`.
- Investigations move to a new layout (`aegismesh.investigations/v3`) the first
  time this version starts. Earlier versions refuse it: back up
  `console.state_dir` before upgrading. No copy of the old file is kept.
- Round 9 (ADR-0028). **Removed** the `X-AegisMesh-Action` response header
  from the MCP sensor; the action stays in evidence. **Changed defaults**
  that were visible on the wire: SSH banner `SSH-2.0-AegisMesh` →
  `SSH-2.0-OpenSSH_9.6`, HTTP `Server: AegisMesh` (persona omitted) →
  `nginx`, MCP `serverInfo.name` `aegismesh-canary` → `internal-tools`;
  explicit values are unchanged. **Rule behaviour:** EXF-001 drops its
  path-target alternatives (which practically never matched) to the new
  observe-only PRB-001, so a dotfile probe is now visible without becoming a
  high-severity refuse; ESC-001 no longer fires on a bare JSON-RPC
  `"method":"tools/call"` envelope (it fired, medium → `isolate` by
  default, on every benign MCP request text seen by an HTTP or TCP decoy).
  Rule IDs and registry order are unchanged; PRB-001, TRV-001, DRP-001 are
  appended and never enforce. The demo summary lists PRB-001 (it reads
  `.env`). MCP GET/wrong content type now answer JSON-RPC error bodies
  instead of Go text. SSH and TCP sensors close connections over the
  per-source cap (defaults 16 and 32); previously a single source could
  use all 128/256 slots. SSH host keys now persist across restarts unless
  `ssh.ephemeral_host_key` is set. Accept errors no longer stop the runtime.
  `/readyz` can answer 503 `disk_low`.
- Existing rule IDs/order and their enforcement actions are preserved. The nine
  appended detection rules never enforce. HT-001 adds `critical` severity to
  catalog/evidence; JSON rule metadata adds a `frameworks` list. Native finding
  metadata may include `ai_family`, `credential_class`, `token_id`.
- Demo now records eleven observations and eight dry-run proposals. COR-007
  distinctness cannot be replayed from disk; no auth-attempt digests persist.

## [v0.2.0] — 2026-11-16

This release adds a fourth (SSH) sensor, deterministic dry-run recommendations, optional evidence
encryption, an authenticated operator console with an embedded UI, and several experimental
multi-node and identity features. It is an early platform: nothing here is a production-readiness
claim, and features marked experimental have not been exercised beyond the checks recorded in
[docs/verification.md](docs/verification.md).

### Upgrade notes

- **Minimum Go is 1.27.4** (`go.mod`, CI, release workflow and the container builder). Older
  toolchains cannot build this version.
- **Encrypted segments are written as container v3** (authenticated checkpoints). Encryption is
  opt-in; plaintext remains the default for data directories that have never enabled it. Sealed v2
  segments written by pre-release builds remain readable; unfinished v2 segments fail closed with
  guidance. There is no in-place migration.
- **Console and fleet-hub state moves under `tenants/default`** automatically on first start with
  this version (no data is rewritten; an interrupted move resumes). Take a backup first; this
  changelog documents no downgrade path.
- **New direct dependencies** (all Apache-2.0 or BSD): `filippo.io/age` v1.3.2,
  `github.com/coreos/go-oidc/v3` v3.21.0, `golang.org/x/oauth2` v0.38.0 and
  `github.com/go-jose/go-jose/v4` v4.1.4, plus `golang.org/x/crypto` v0.59.0 (SSH). See
  [docs/license-policy.md](docs/license-policy.md).
- No tag, release, container image, binary signature or provenance attestation for v0.2.0 existed
  when this entry was written; see [docs/RELEASE.md](docs/RELEASE.md).

### Added

Sensors, detection and responses

- Authentication-only SSH deception sensor: synthetic password/public-key authentication, in-memory
  Ed25519 host key per sensor instance, bounded sessions, and unconditional rejection of channels
  and global requests (#46).
- Optional per-sensor `process_isolation` running a fixed same-binary worker over a bounded stdio
  protocol. Fault containment only, not a sandbox; off by default (#54).
- Deterministic detection rules for prompt-injection and abuse patterns, attached to HTTP, TCP and
  MCP observations and stored as evidence (#3, #50).
- Opt-in OpenAI-compatible and Ollama response providers with destination classification, redirect
  and proxy refusal, and time/byte caps; provider output stays untrusted data (#6).
- Outbound destination policy for every self-initiated connection (cloud-metadata ranges always
  denied, private ranges opt-in) (#4).
- Policy actions on detection findings, limited to decoy response behavior, and a hardened MCP
  JSON-RPC gateway with decoy resources and prompts (#7, #8).
- Correlation engine, off by default: COR-001..COR-004 signals recorded as `correlation_signal`
  evidence, observations only (#18-#22, #40).
- Opt-in HMAC-signed webhook evidence stream with bounded queue, counted drops and DNS-rebinding-safe
  dialing (#15-#17).
- Data-only observer extensions: digest-verified out-of-process processes that receive stored
  observations and may return only an event-linked acknowledgement (#14, #53).

CLI

- `aegismesh demo` (one-command synthetic HTTP/TCP/MCP/SSH scenario on OS-assigned loopback ports)
  and `demo --console` (#52).
- `aegismesh recommend`: deterministic, evidence-linked, dry-run-only operator guidance (#51).
- `inspect export --profile ecs`: ECS-compatible local projection that preserves the native
  envelope; `inspect list --classification` and `--finding` filters (#11, #41, #43).
- `aegismesh rules list|explain|test` over one rule catalog, with offline evaluation of supplied
  text (#23-#29).
- `aegismesh healthcheck --live|--ready` for shell-less exec probes (#37).
- `init` provider profiles, `validate --effective` policy preview and `doctor` readiness reporting
  (#10, #11); credential safety gate for `migrate beelzebub` (#12).
- `console token` and `console hash` for generating operator credentials (#74).

Evidence at rest

- Opt-in age/X25519 evidence encryption with explicit read identities, key rotation, mixed-history
  retention, and fail-closed handling of wrong keys, corruption and plaintext downgrade (#73).
- Encrypted container v3 with authenticated checkpoints: `inspect` and `recommend` read an open
  segment through its last checkpoint with explicit incompleteness notices; `--require-sealed` demands
  strict completeness; `doctor` warns about interrupted segments without keys (#77).

Operator console

- Operator console API, disabled by default: viewer/analyst/admin token roles, ephemeral sessions
  with CSRF protection, bounded in-memory evidence index, live SSE stream, operator investigations
  and a hash-chained private audit log. It cannot control sensors or change policy, configuration or
  evidence (#74).
- Embedded console UI served by the same listener when `console.enabled` is true: plain HTML, CSS and
  ES modules, no build step, no third-party code, strict CSP, evidence rendered as text only; `make
  ui-test` runs its tests (#75).
- Console UI polish: elevation, icons, sparklines, event side panel with keyboard navigation, command
  palette, and documented motion rules (#78).
- Static landing page and design-system reference under `site/` (#75). Not deployed anywhere.

Experimental, opt-in multi-node and identity features

- **Fleet inventory (experimental):** hub and agent roles in the same binary, private Ed25519 node
  identities, one-time enrollment tokens, signed heartbeats, permanent revocation and a console
  inventory screen. The hub cannot command nodes (#76).
- **Evidence forwarding (experimental):** agent to hub, off by default on both ends. Best effort with
  counted loss, a memory-only oldest-drop queue (4,096 events / 16 MiB) and no on-disk spool; the
  local store stays authoritative. Hub copies inherit hub encryption; the console shows evidence
  origin, per-node counts and forwarding state (#79, #81).
- **Single sign-on via OpenID Connect (experimental):** Authorization Code with PKCE (S256), explicit
  role and tenant mappings, bounded provider egress. Operator-token login stays enabled unless
  `token_login: false`; logout is local only. Exercised only against local test providers (#80).
- **Logical tenant isolation (experimental):** up to 32 declared tenants, one active tenant per
  session, partitioned indexes, investigations, audit and fleet registries, independent quotas. One
  process, OS user, data directory and encryption recipient are still shared (#80, #81).

Deployment and supply chain

- Helm chart with values schema, default-on ingress NetworkPolicy, opt-in PodDisruptionBudget,
  dedicated ServiceAccount and exec probes; contract-tested, not run against a real cluster
  (#30-#39).
- `make bench` and [docs/architecture/performance.md](docs/architecture/performance.md): opt-in
  backend benchmarks and a measured performance pass with stated limits (#82).

### Changed

- **Go 1.27.4 is the minimum toolchain** and is pinned across local gates, CI, releases and the
  container builder; local tools derive it from `go.mod` (#72).
- Dependencies: `golang.org/x/crypto` v0.59.0, `golang.org/x/sys` v0.50.0, plus the new modules listed
  in the upgrade notes (#72, #73, #80).
- Encrypted segments are written as container v3 (#77).
- Console and fleet-hub state is stored under `tenants/<tenant>/`; legacy state migrates into
  `tenants/default` (#80).
- Console static assets other than the index are served gzip-compressed with strong ETags and
  `304` support; the index stays `no-store`. Per-sensor overview buckets are capped at 64 (#80).
- Console evidence queries and overview use secondary indexes and snapshots instead of full scans.
  Measured on synthetic data; several worst cases and noisy controls are documented rather than hidden
  (#82).
- Configuration accepts port `0` (OS-assigned ephemeral port); the privileged-port policy applies only
  to ports 1..1023.
- Release, SBOM and workflow definitions use immutable references (full-SHA Actions, digest-pinned
  base images, pinned Go tools) and a deterministic CycloneDX SBOM check (#47).
- HTTP rule precedence, catch-all semantics and the provider context contract are documented where
  they are enforced.

### Fixed

- Verified export and segment reads now fail closed on metadata, open or scan errors instead of
  skipping evidence; export no longer risks overwriting source evidence (#43, #44).
- Historical encrypted v2 segments require authenticated completion footers, rejecting truncation at
  frame boundaries and changed record order. Malformed authenticated event JSON fails closed instead
  of being skipped.
- Storage enforces one shared 1 MiB maximum stored-envelope boundary across configuration,
  plaintext/encrypted writers and readers, so no accepted write is unreadable at the configured limit.
- `storage.max_event_bytes` is an actual runtime/store bound rather than a validation-only setting;
  oversized envelopes are rejected before segment mutation (#56).
- MCP sensor returned an empty `{}` body (HTTP 200) for unparseable JSON-RPC; protocol errors now
  always render complete JSON-RPC error envelopes, and notifications answer 202.
- `ext verify` panicked when a public key was provided for an unsigned manifest; it now fails with a
  clear signature error.
- `migrate beelzebub` ignored its flags (`--write`, `--out`, `--force`); interleaved flag/positional
  parsing is implemented.
- Data race between sensor `Addr()`/`Close()` across goroutines; listener access is synchronized in
  all sensors, and producer shutdown is serialized.
- `/readyz` no longer reports ready before sensor startup completes; runtime status counts listeners
  only after each successful start.
- Runtime maintenance goroutine leaked after shutdown; it now terminates via a closed channel and is
  joined before storage closes.
- Duplicate sensor ids from same-named import sources collided at emit time; deterministic suffixing
  with an explicit note.

### Security

- Go 1.27.4 and `golang.org/x/crypto` v0.59.0 replace the unsupported Go 1.25 line and include the SSH
  fixes for GO-2026-6354 and GO-2026-6355 (#72). `make vuln` runs the pinned govulncheck.
- Extension subprocesses inherited the operator's full environment; they now run with a fixed minimal
  environment and the manifest directory as working directory.
- Redaction missed JSON-style credential keys (`"password": "..."`) and left artifacts from groupless
  patterns; per-pattern replacements plus a JSON-key rule close the gap.
- Importer refuses inline credential material in Beelzebub sources (#12).
- Untrusted input still has no path to `os/exec`, filesystem path selection, configuration mutation or
  enforcement; observer extension output is acknowledgement-only (#53).

## [v0.1.0] — 2026-08-22

First foundation batch: a complete, tested vertical slice of the deception runtime.

### Added

- CLI `aegismesh`: `init`, `doctor`, `validate`, `run`, `inspect` (list/show/export), `migrate beelzebub`,
  `version`, `completion`; human and JSON output modes; dry-run support.
- Schema-versioned configuration (`aegismesh.io/v1alpha1`) with strict validation, environment overrides,
  documented precedence, and secure defaults (loopback bind, unprivileged ports).
- Sensors: HTTP deception sensor; TCP deception sensor; MCP canary endpoint (JSON-RPC 2.0 over streamable
  HTTP POST) with synthetic canary tool semantics.
- Policy gate with static rules plus a deterministic local LLM provider (offline by default); provider
  output handled as untrusted data.
- Event envelope `aegismesh.event/v1`: non-enumerable IDs, RFC3339Nano timestamps, per-process sequence,
  SHA-256 payload integrity hash, redaction record. JSONL storage with size rotation and count/age retention.
- Loopback admin listener: `/healthz`, `/readyz`, `/metrics` (Prometheus text exposition), `/version`.
- Extension model: manifest schema `ext.aegismesh.io/v1alpha1`, digest (+optional ed25519) verification,
  out-of-process reference host with handshake/deadline/output-cap/revocation contract tests.
- Clean-room Beelzebub YAML importer (`aegismesh migrate beelzebub`): dry-run default, compatibility report
  with exact unsupported fields, sources never modified.
- Deployment: multi-stage non-root Dockerfile, docker compose demo, reviewable install script.
- CI: formatting, vet, build, race tests, fuzz seeds, govulncheck, secret scan, license check, SBOM,
  container build/scan where tooling permits; workflows pinned to immutable commit SHAs.

### Security

- Secure-by-default posture enforced in code: no exec path from untrusted input; bounded queues/bodies/
  sessions; redaction before storage; observation-vs-incident distinction encoded in the event envelope.
