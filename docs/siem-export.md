# Local SIEM event files

`aegismesh export events --data-dir ./data --format cef` reads local evidence
through the same encrypted/checkpoint reader as `inspect`, verifies envelopes
and payload hashes, and writes a deterministic file encoding to stdout.
`--format` accepts `cef`, `syslog-rfc5424`, `otlp-json`, `ecs`; `--out FILE`
creates a new mode-0600 file and refuses existing files/symlinks. The only path
selector is the explicit operator flag. `--since RFC3339` selects an inclusive
lower timestamp bound after verification. `--identity FILE` is repeatable;
`--require-sealed` requires final encrypted seals. Open/checkpoint notices go
to stderr. There is no network transport, retry queue, collector URL or egress.

Every local input is verified before output, including events excluded by
`--since`. At most 16,384 envelopes are read; exceeding that cap fails closed,
not silently truncates. The output is measured first and capped at 64 MiB. Corrupt lines,
invalid envelopes and integrity failures suppress the whole output. Output
filesystem failures can leave an incomplete new file; no atomic-file guarantee
is made. Sort order is timestamp, authenticated origin, then event ID.

The analyst console route `/api/v1/export/events` uses exactly one of `session`,
`source`, `investigation`, `campaign`, `window`, plus `format`; scoping matches indicator
exports; a window also takes the filters of the visit list, and with them
`include=visits` (only the visits that match, the default) or `include=visitors` (every
event of those visitors in the window). It covers every event
in the index, resolves origin-qualified native envelopes with no related-event
traversal, and fails if any selected reference was evicted meanwhile. A file has
at most 16,384 events and 64 MiB. Where the index does not reach the start of a
window, the file says so: in its headers (`X-AegisMesh-Complete: false`,
`X-AegisMesh-Covers-Since`) and inside, in a form each format allows.
`GET /api/v1/export/plan` says beforehand what fits and how large it is.
No URI chooses a disk path. Successful downloads are audited before
bytes, use filenames built from fixed words and carry no-store/bounds headers.

CEF is newline-delimited CEF:0, mapped to the ArcSight extension dictionary
(Common Event Format, version 25) so a SIEM can match it to firewall logs:

| CEF | Value |
| --- | --- |
| Signature ID, Name | the most severe catalog rule of the event and its title; without a rule, the classification and a fixed name |
| Severity | 0..10, table below |
| `src` | the visitor's address when it is IPv4, as the dictionary defines `src` |
| `c6a2`, `c6a2Label` | the address when it is IPv6, with the label `Source IPv6 Address` the dictionary requires |
| `dpt` | the decoy's port, when the configuration fixes one |
| `app`, `proto` | `HTTP`, `MCP` or `SSH`; `TCP` |
| `act` | the detection action (`observe`, `tag`, …) when a rule matched |
| `cat` | the classification: `interaction`, `canary_invocation`, `correlation_signal` |
| `rt`, `externalId` | time in milliseconds, event ID |
| `deviceExternalId` | the instance name |
| `cs1`..`cs4` | node ID, sensor ID, raw source key, every rule ID |
| `msg` | the redacted one-line summary |

A source that is not an address leaves `src` and `c6a2` out; `cs3` always has
the raw key. The visitor's port is not recorded, so there is no `spt`. The
header contains only catalog text and fixed words; text a visitor controls
appears in extension values alone, with backslashes and equals signs escaped,
and control characters, format characters and the Unicode line separators
replaced by spaces.

RFC 5424 uses facility local0
(16), APP-NAME `AegisMesh`, NILVALUE host/procid, MSGID `observation`, six
fractional timestamp digits and SD-ID `aegismesh@32473` (documentation PEN).
Structured data quotes, backslashes and closing brackets are escaped; all
variable line controls are replaced. This PEN is for example/file format use,
not a registered production enterprise identifier. Messages describe redacted
observations; no request body, prompt, argument preview or credential is copied
into CEF/syslog/OTLP. ECS preserves native redacted evidence.

| Highest catalog finding severity | CEF | Syslog severity | OTLP severityNumber |
| --- | ---: | ---: | ---: |
| none / info | 0 | 6 (informational) | 9 (INFO) |
| low | 1 | 5 (notice) | 9 (INFO) |
| medium | 4 | 4 (warning) | 13 (WARN) |
| high | 7 | 3 (error) | 17 (ERROR) |
| critical | 10 | 2 (critical) | 21 (FATAL) |

Severity describes the observation's catalog metadata, not a confirmed incident.
A correlation signal has the severity of its rule in the catalogue (`aegismesh rules
list`): COR-008 is critical, so CEF 10. Before ADR-0033 signals were exported as none.
OTLP uses INFO for both low and none/info; `severityText` retains the catalog
label. No field establishes SIEM incident severity.

**OTLP is format only; AegisMesh does not ship an OTLP exporter.** The JSON
file has `resourceLogs[].scopeLogs[].logRecords[]` with `timeUnixNano` as a
nanosecond decimal string, numeric severity, string body and typed string
attributes. Supported timestamps are Unix epoch through Go's signed-nanosecond
maximum (2262-04-11); others fail closed for this encoding. It is not OTLP/HTTP,
gRPC, delivery, acknowledgement or collector interoperability evidence.
ECS is NDJSON through `ecsexport` ([field mapping](ecs-export.md)), with the
address in `source.ip`, the rule in `rule.*`, the unmodified native envelope and an
additional `aegismesh.node_id` field distinguishing colliding fleet IDs.
Golden/escaping/fuzz-seed tests prove local bytes; no external SIEM was tested.
