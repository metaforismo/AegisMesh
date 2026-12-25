# Case saves, late events and the analysis sample — 2026-12-25 (round 11, ADR-0029)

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

**Proposal (not built).** One bounded file per tenant beside the console state,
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
