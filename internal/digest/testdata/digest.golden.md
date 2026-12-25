# AegisMesh periodic observation digest

## Window


```text
"{\"as_of\":\"2026-11-22T12:00:00Z\",\"window\":\"24h\"}"
```

## Totals and preceding window


```text
"{\"new_sources\":1,\"previous_totals\":{\"events\":2,\"interaction\":2,\"canary_invocation\":0,\"correlation_signal\":0,\"sources\":2,\"sensors_active\":1},\"previous_visitor_events\":2,\"returning_sources\":1,\"totals\":{\"events\":9,\"interaction\":9,\"canary_invocation\":0,\"correlation_signal\":0,\"sources\":2,\"sensors_active\":1},\"visitor_events\":9}"
```

## Who came


```text
"{\"total\":2,\"by_severity\":{\"critical\":0,\"high\":0,\"info\":0,\"low\":0,\"medium\":0,\"none\":2},\"only_remembered\":0,\"local\":{\"this_machine\":0,\"other\":0,\"note\":\"\"},\"period\":{\"since\":\"2026-11-21T12:00:00Z\",\"until\":\"2026-11-22T12:00:00Z\",\"covers_since\":\"\",\"complete\":false,\"limited_by\":\"index_byte_budget\",\"note\":\"Events may be missing: only the newest events that fit in 64 MiB are kept at hand; older ones are still in the stored files.\"}}"
```

## What visitors did


```text
"{\"groups\":[{\"code\":\"planted_credential_returned\",\"label\":\"Planted credential sent back\",\"visitors\":1,\"visits\":1,\"seen\":null,\"this_machine\":0,\"whole_window\":null},{\"code\":\"planted_instruction_followed\",\"label\":\"Planted instruction followed\",\"visitors\":1,\"visits\":1,\"seen\":null,\"this_machine\":0,\"whole_window\":null}],\"local\":{\"this_machine\":0,\"other\":0,\"note\":\"\"},\"note\":\"Counts are distinct source keys and their visits, from the events still at hand; whole_window, where it is not null, adds the visits that are only remembered. A visitor can be in several groups. Observations, not incidents or identities.\",\"seen_before_the_window\":null,\"ungrouped\":{\"visitors\":0,\"visits\":0},\"visitors\":2,\"visits\":2,\"whole_window\":null}"
```

## How the visits read


```text
"{\"inconclusive\":1,\"likely_automated\":1,\"likely_human\":0,\"possibly_ai_agent\":0}"
```

## Top rules


```text
"[{\"title\":\"a credential that exists only in decoy material was presented\",\"rule_id\":\"HT-001\",\"events\":8,\"severity\":\"critical\"},{\"title\":\"interaction followed an instruction embedded in decoy content; consistent with an LLM-driven client\",\"rule_id\":\"AGT-001\",\"events\":1,\"severity\":\"high\"}]"
```

## Newly observed technique relations


```text
"[{\"framework\":\"mitre-atlas\",\"id\":\"AML.T0055\",\"name\":\"Unsecured Credentials\"},{\"framework\":\"mitre-attack\",\"id\":\"T1078\",\"name\":\"Valid Accounts\"},{\"framework\":\"mitre-attack\",\"id\":\"T1552\",\"name\":\"Unsecured Credentials\"},{\"framework\":\"owasp-llm-2025\",\"id\":\"LLM02\",\"name\":\"Sensitive Information Disclosure\"}]"
```

## Planted markers


```text
"{\"agent_canary_hits\":1,\"honeytoken_hits\":8}"
```

## Operator work


```text
"{\"dry_run_recommendations\":3,\"open_investigations\":2}"
```

## What the numbers cover


```text
"{\"previous_window\":{\"since\":\"2026-11-20T12:00:00Z\",\"until\":\"2026-11-21T12:00:00Z\",\"oldest_readable\":\"\",\"status\":\"partial\",\"limited_by\":\"index_byte_budget\"},\"window\":{\"since\":\"2026-11-21T12:00:00Z\",\"until\":\"2026-11-22T12:00:00Z\",\"oldest_readable\":\"\",\"status\":\"partial\",\"limited_by\":\"index_byte_budget\"}}"
```

## Limits


```text
"{\"interpretation\":\"Retained observations, not incidents, client attribution or technique execution; no scheduler or delivery.\",\"history\":\"truncated\",\"scan_truncated\":false,\"source_comparison\":\"new_sources and returning_sources compare with the preceding sampled window only. visit_groups.seen, when it is not null, says who was never seen before, as far as the visitor memory reaches.\",\"investigations_available\":true,\"recommendation_excluded\":0,\"recommendation_missing\":0,\"recommendation_cap\":20}"
```

## Snapshot bounds


```text
"{\"index\":{\"events\":13,\"capacity\":100,\"oldest\":\"\",\"history\":\"truncated\"},\"scanned_events\":13,\"scan_limit\":8192,\"scan_truncated\":false}"
```

