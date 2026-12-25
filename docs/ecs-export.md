# ECS-compatible evidence export

Status: implemented mapping `aegismesh.ecs/v2`, targeting Elastic Common Schema
9.4.0. This is a documented compatibility profile, not a claim that every ECS
field or every Elastic integration is supported.

Run it locally against already-persisted evidence:

```text
aegismesh inspect export --data-dir ./data --out evidence.ecs.ndjson --profile ecs --verify
```

The command performs no network activity. It preserves the full native
`aegismesh.event/v1` envelope in every output record, so the ECS projection does
not become the only copy of AegisMesh-specific evidence.

## Mapping v2

v2 only adds fields to v1; every v1 field keeps its name and value except
`aegismesh.mapping_version`.

| ECS-compatible field | Native source or fixed value |
|---|---|
| `@timestamp` | `envelope.time` |
| `ecs.version` | `9.4.0` |
| `event.action` | `envelope.classification` |
| `event.dataset` | `aegismesh.evidence` |
| `event.hash` | `envelope.integrity.payload_sha256` |
| `event.id` | `envelope.id` |
| `event.kind` | `event` — an observation, never an incident assertion |
| `event.module` | `aegismesh` |
| `event.sequence` | `envelope.seq` |
| `event.severity` | 0, 1, 4, 7 or 10 for none/info, low, medium, high, critical (as in CEF) |
| `log.level` | the severity label, when a rule set one |
| `source.address` | the raw source key, whatever its form, as ECS asks |
| `source.ip`, `related.ip` | the same address, only when the key is an IPv4 or IPv6 address |
| `destination.port` | the decoy's port, when the configuration fixes one |
| `rule.id`, `rule.name`, `rule.category` | the most severe catalog rule, its title and family (`detection` or `correlation`) |
| `observer.vendor` | `AegisMesh` |
| `observer.name` | `envelope.instance` |
| `observer.product` | `AegisMesh` |
| `observer.type` | `sensor` |
| `service.address` | `envelope.sensor.listen` |
| `service.name` | `envelope.sensor.id` |
| `service.type` | `envelope.sensor.kind` |
| `network.protocol` | known sensor kind (`http`, `mcp`, `ssh`, or `tcp`) |
| `network.transport` | `tcp` for those known sensor kinds |
| `aegismesh.mapping_version` | `aegismesh.ecs/v2` |
| `aegismesh.rule_ids` | every catalog rule of the event |
| `aegismesh.detection_action` | the stored detection action, when a rule matched |
| `aegismesh.envelope` | complete native envelope, including redaction and observation |

Source, rules, severity and action come from the bounded projection every reader
of the evidence shares (`evidenceindex.Project`). The mapper interprets no other
part of the sensor-private observation: HTTP, user and threat field sets stay
empty, because those payloads do not form one versioned contract. The visitor's
port is not recorded, so there is no `source.port`. `event.kind` stays `event`:
an observation is not an alert. `event.category` and `event.type` are not set.

## Compatibility and failure behavior

- Omitting `--profile` retains the native export bytes and ordering.
- The output is deterministic for a given envelope sequence.
- `--verify` is on by default. Any corrupt line, structurally invalid envelope,
  or integrity mismatch fails the whole export without replacing the target.
- `--verify=false` skips invalid records with a warning. This is a recovery aid,
  not verified evidence.
- Export refuses a destination that resolves to a source evidence segment,
  including through a symlink or hard link.
- The profile writes NDJSON only; it does not configure Elasticsearch, transmit
  events, create indices, or promise dashboard compatibility.

Primary schema references: [ECS field reference](https://www.elastic.co/docs/reference/ecs/ecs-field-reference),
[ECS guidelines](https://www.elastic.co/guide/en/ecs/current/ecs-guidelines.html),
[event fields](https://www.elastic.co/docs/reference/ecs/ecs-event),
[observer fields](https://www.elastic.co/docs/reference/ecs/ecs-observer),
[source fields](https://www.elastic.co/docs/reference/ecs/ecs-source), and
[rule fields](https://www.elastic.co/docs/reference/ecs/ecs-rule). The v2 fields
were checked against the ECS 9.4.0 definitions.
