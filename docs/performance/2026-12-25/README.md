# Case saves, late events, the analysis sample and the visitor memory — 2026-12-25 (ADR-0029, ADR-0031)

Apple M3, 8 cores, macOS, Go 1.27.5, branch `feat/lasting-evidence`. The host
was shared with other agents (1-minute load 7 to 20), so absolute latencies are
pessimistic; compare before with after.

## Saving an investigation

`go test -run xxx -bench AddNote -benchtime=30x -benchmem ./internal/console/investigations`:
one note on a small case, alone or beside 999 others (27 MiB of notes).

| Store | Before | After |
|---|---|---|
| 1 case | 14.6 ms, 16 KB, 46 allocs | 6.0 ms, 35 KB, 93 allocs |
| 1,000 cases | 180.6 ms, 93.4 MB, 2,071 allocs | 8.4 ms, 0.19 MB, 98 allocs |

What remains is one synced file replacement; the single-case difference is host
noise. A save no longer depends on the other cases, and readers no longer wait
for it.

## Late timestamps (S6)

50,000 adds, 10% of them landing mid-history (`-tags stress`,
`TestStressS6IndexLateTimestamps`; [s6.jsonl](s6.jsonl)):

| | p50 | p95 | p99 | max |
|---|---|---|---|---|
| before | 0.004 ms | 0.764 ms | 2.19 ms | 179.6 ms |
| after | 0.005 ms | 0.018 ms | 0.044 ms | 6.0 ms |

One late insert into 50,000 entries (`BenchmarkLateInsert`): 265 µs → 4.0 µs;
into 5,000: 18.7 µs → 1.5 µs. The before-run is faster than on 2026-11-30 because
the host was less loaded. The order is unchanged:
`TestTimelineMatchesLinearInsertion` and
`TestIndexOrderMatchesLinearInsertionWithEviction` compare it with the previous
insertion under ties, reversal, repeated gaps and eviction.

## What the 8,192-event sample leaves out

*State before ADR-0032. The sample now has up to 16,384 events, on this history all
13,321 of the index, and visitor figures are completed from the visitor memory.*

Sessions, campaigns and actor readings use the newest 8,192 events. A one-off
measurement (not committed) compared them with a computation over everything the
large demo seed stores: 57,464 events, 51 MiB, seven days. Three runs agreed on
every count. This is synthetic traffic; the shares will differ in the field.

| | All stored | Sample | |
|---|---|---|---|
| Time covered | 7 days | about 24.5 hours | the index itself held 13,321 events |
| Sources | 1,075 | 363 | 712 (66%) absent |
| Sessions | 3,165 | 456 | 14% |
| Campaigns | 40 | 28 | 12 absent |
| Sources present in both | 363 | 363 | 309 (85%) undercounted and with a first sighting that is too late |
| Returning sources shown with a single session | | 228 | 63% of the sources in the sample |
| Newest session of a source cut or read differently | | 0 | the recent picture is right |

The sample answers "what is happening now" correctly. It answers "have we seen
this source before, and since when" wrongly for most sources.

**Cost of a summary per source**, modelled as counts, first and last sighting,
sensors, rules, highest severity and the last 16 sessions (id, times, count,
assessment, a step-sequence digest):

| | Measured |
|---|---|
| Size | 1.07 MiB JSON for 1,075 sources (174 KiB gzip); median 903 bytes, largest 3.0 KiB |
| Encode / write and sync / decode | 3 to 4 ms / 4 to 8 ms / 6 to 7 ms |
| Building sessions from all stored events | 150 to 174 ms (18 to 29 ms for the sample), without reading them from disk |
| Most sessions of one source | 11 |

**Proposal.** Built differently: see [visitor memory](#visitor-memory) below and
ADR-0031. The memory counts events as they are stored rather than closed visits, so
it never has to be joined with the sample. The proposal as it was: one bounded file per tenant beside the console state,
at most 10,000 sources with 16 sessions each. That is about 10 MiB at this average
size, so write it as 16 or more hashed parts and only the changed ones, at most
once a minute. Update it when a session closes (30 minutes idle), not per event,
and rebuild it from the stored segments when it is missing or older than they
are. Evict the source seen least recently, and count evictions. It would hold
derived facts only, never observations, but source addresses and sessions would
outlive `max_age_days`, so it needs its own age limit and, like case evidence, must
be off when evidence is encrypted. The console would show "first seen" and
"earlier sessions" from it and keep reading the current picture from the sample.

What it would gain on this data: correct first sightings and counts for the 309
undercounted sources, the 712 absent ones, and the 12 absent campaigns through
the step digests. What it would not gain: events to open for those older sessions,
unless they are still stored or kept with a case. Open questions: whether the actor
reading of an old session should be stored or recomputed when rules change
(storing it needs the rule version beside it), and a flood of one-event sources,
which would turn the 10,000 entries over; keep sources with a rule match longest.

## Visitor memory

Same host and Go version, branch `feat/visitor-memory`, 1-minute load 5 to 6.

**What it recovers.** `TestSeedsMatchFullComputation` compares every figure of every
address, visit and campaign with a computation over all stored events, counted live
with a restart and a crash on the way, and again after a rebuild. All are equal.

| Large seed, 57,464 stored events | Sample | Memory |
|---|---|---|
| Addresses | 363 | 1,075 of 1,075 |
| First sighting too late | 309 | 0 |
| Campaigns | 28 | 40 of 40 |

**Start-up**, `make perf`, large seed:

| | Time |
|---|---|
| Read, verify and index 57,464 events, as before | 1.10 s |
| The same and build the memory | 1.37 s |
| The same with a saved memory | 1.17 s, of which 20 ms loading it |
| First save, 0.65 MiB in 33 files | 124 ms |

**At the limits**, 10,000 addresses (`TestCostAtTheLimits -v`):

| Visits per address | Heap | Disk | Save all | Save one change | Load | Group campaigns |
|---|---|---|---|---|---|---|
| 1 | 5.4 MiB | 2.3 MiB | 141 ms | 8 ms | 49 ms | 1.3 ms |
| 3 | 8.5 MiB | 4.5 MiB | 140 ms | 13 ms | 90 ms | 3.4 ms |
| 16, until the 16 MiB limit evicts | 14.0 MiB | 9.4 MiB | 175 ms | 10 ms | 178 ms | 9.6 ms |

Saves run in the background; appends wait only while references to the addresses
are collected. The write rate is at most 32 KiB/s on average, so rewriting 9.4 MiB is
followed by a pause of five minutes; 2.8 GB a day is the most a tenant can write.

**Per event** (`-bench Record`): 0.31 µs and 116 B for a returning address, 1.0 µs
and 721 B when every event is a new address and evicts another. An index insert takes
14 to 40 µs (SSE table of `make perf`).

**Requests**, p50 / p95 on the large seed: remembered sources 2.6 / 5.5 ms; sources 24h
1.1 / 1.9 ms; sessions 24h 0.8 / 1.0 ms; visit groups 24h 1.5 / 1.9 ms; campaigns
0.16 / 0.18 ms, or 6.1 / 12.2 ms with an append before each.

## Answers over the whole index (ADR-0032)

`make perf`, large seed, same host, branch `feat/operator-second-pass`. The sample now has
13,321 events instead of 8,192, and figures are completed from the visitor memory. p50 / p95:

| Request | Before | After |
|---|---|---|
| Overview 24h | 3.9 / 5.7 ms | 7.2 / 10.2 ms (4.6 / 6.9 ms in a second run) |
| Overview 7d | 5.6 / 7.3 ms | 12.4 / 21.3 ms |
| Sessions 7d | 0.9 / 1.4 ms | 1.0 / 1.7 ms |
| Visit groups 7d | 1.5 / 2.0 ms | 9.7 / 16.0 ms |
| Digest 7d | 6.9 / 17.1 ms | 18.1 / 29.5 ms |
| Sessions 24h, append before each | 14.4 / 21.8 ms | 23.0 / 30.0 ms |
| Campaigns, append before each | 7.0 / 14.8 ms | 9.9 / 16.9 ms |
| Live heap after every endpoint once | 64.4 MiB | 69.7 MiB |

Not part of `make perf`: an export plan takes about 0.9 s (24 h) and 1.5 s (7 d); an ECS file
of 13,321 events 0.48 s and 2.4 MB of memory while it is sent; the deletion check of
200 events over 46 MiB of segments 50 to 160 ms; the open cases on a list 2.3 s once after
a start with 1,000 cases of 200 events, and 6 ms afterwards.
