// The in-product guide: what the console's words mean. Plain data, so the
// Guide screen, the "what is this?" tips and the palette read one source,
// and a test checks every cross-reference resolves.
//
// Copy rules: describe what the product does today, state limits plainly,
// never claim detection of something the runtime does not do. Everything
// here is interface text written by the project, never API data.

export const GLOSSARY = Object.freeze([
  {
    id: 'observation',
    term: 'Event (observation)',
    group: 'Reading events',
    short: 'One thing a decoy sensor recorded. An observation, not an incident.',
    body: [
      'Every row in Events is one stored envelope: a connection, a request, a tool call, or a derived correlation signal, with the time, the sensor that saw it and the source it came from.',
      'An event says what happened against a decoy. It does not say who was behind it or whether it matters. Deciding that is your call, and a case is where you record it.',
    ],
    see: ['incident', 'classification', 'evidence'],
  },
  {
    id: 'incident',
    term: 'Observation vs incident',
    group: 'Reading events',
    short: 'The console never declares an incident. Counts are observations.',
    body: [
      'Decoys have no legitimate users, so any touch is worth a look, but a scanner, a misconfigured script and a targeted operator can all produce the same event. Classification is mechanical; incident determination requires a person.',
      'For that reason changes against the previous window are printed in neutral ink: more observations are not "worse" and fewer are not "better".',
    ],
    see: ['observation', 'recommendation'],
  },
  {
    id: 'classification',
    term: 'Classification',
    group: 'Reading events',
    short: 'Interaction, decoy tool call or correlation signal. Mechanical, never a verdict.',
    body: [
      'Interaction (circle): ordinary contact with a decoy, such as a request, a login attempt, or listing an MCP server\'s tools.',
      'Decoy tool call (diamond): someone called a tool on an MCP decoy. Tools like these exist only to be found, so there is no legitimate reason to call one. The API calls it a canary invocation.',
      'Correlation signal (triangle): a derived event written by a correlation rule that links several earlier events, for example one source switching between protocols (protocol hopping) or probing tools. Its related events are listed on its detail page.',
    ],
    see: ['canary', 'correlation'],
  },
  {
    id: 'canary',
    term: 'Decoy tool call',
    group: 'Reading events',
    short: 'A tool on an MCP decoy was called. It is fiction: the answer is canned and nothing runs.',
    body: [
      'Decoy tools look useful, and every answer is a fixed, made-up payload. Listing them is an interaction; calling one is a decoy tool call. Tool names the decoy does not know count too, because probing says something by itself.',
      'It is not the same as planted bait. Calling a tool shows curiosity; sending a planted credential back shows that someone read a decoy and used what they found. In the API, in exports and on the command line this class is called canary_invocation.',
    ],
    cli: 'aegismesh recommend --data-dir DIR --classification canary_invocation',
    see: ['classification', 'honeytoken'],
  },
  {
    id: 'severity',
    term: 'Severity',
    group: 'Findings and rules',
    short: 'The highest severity among an event\'s findings, or "No finding". Shown as a five-step meter plus a word.',
    body: [
      'Severity belongs to findings, not to events: an event takes the highest severity of the detection findings it carries. Most events carry no finding at all, which is normal for decoy traffic.',
      'Severity is not priority. Severity goes up to critical and comes from the rules. Priority goes up to high and is what your team chose for a case.',
      'The minimum-severity filter keeps events at that level or above; it cannot select "No finding".',
    ],
    see: ['finding', 'rule'],
  },
  {
    id: 'finding',
    term: 'Finding',
    group: 'Findings and rules',
    short: 'A detection rule matched an event. Rule-authored text; it never quotes the matched input.',
    body: [
      'A finding carries the rule id, a severity, a confidence and a reason written by the rule\'s author. The reason is interface text; the matched input stays in the event\'s evidence.',
    ],
    see: ['rule', 'correlation', 'severity'],
  },
  {
    id: 'correlation',
    term: 'Findings vs correlation signals',
    group: 'Findings and rules',
    short: 'A finding annotates one event; a correlation signal is a new event that links several.',
    body: [
      'Detection rules look at one event and attach findings to it. Correlation rules look across events and, when their condition holds, write a separate correlation signal that cites the events it was built from.',
      'A signal carries the severity of the rule that wrote it. Signals are stored like any other event and appear in the same lists, but what visitors did and what AegisMesh wrote are counted apart: “40 events and 5 signals”.',
    ],
    see: ['finding', 'classification'],
  },
  {
    id: 'rule',
    term: 'Rule',
    group: 'Findings and rules',
    short: 'A detection or correlation rule from the runtime\'s registry. Rules screen lists them.',
    body: [
      'Rule ids such as PI-001 appear on events and in the Top rules panel. Selecting one filters the events that cite it.',
    ],
    cli: 'aegismesh rules list',
    see: ['finding', 'correlation'],
  },
  {
    id: 'evidence',
    term: 'Evidence text',
    group: 'Reading events',
    short: 'Text in tinted monospace came from the attacker, exactly as received.',
    body: [
      'Paths, previews, user agents, tool names, summaries and source keys are attacker-controlled. The console shows them as plain text on a yellow label and never interprets them: no links, no markup, no formatting.',
      'Long values are shortened in tables; hover or focus them to read the full value, or open the event.',
    ],
    see: ['source', 'observation'],
  },
  {
    id: 'source',
    term: 'Source, or visitor',
    group: 'Reading events',
    short: 'The address an event came from, as the decoy recorded it. “Visitor” means the same, where people are counted.',
    body: [
      'Addresses can be spoofed, shared or relayed, so a source is a lead, not an attribution. Its page shows everything it did, its visits over time, and the gaps between its events.',
      '“This machine” beside an address (“Machine” in the event log) means it is a loopback address: the connection came from the machine AegisMesh runs on. A local test, a health check or a proxy in front of the decoy looks like this, and so does a process on that machine. “Private network” means it came from inside a network. Neither is ever written into an address file.',
    ],
    see: ['seenbefore', 'cadence', 'evidence'],
  },
  {
    id: 'seenbefore',
    term: 'Seen before, or a first visit',
    group: 'Reading events',
    short: 'Whether an address had been here before, as far back as visits are remembered.',
    body: [
      'The console keeps a short summary of each address for longer than its events: when it came, how often, what it touched and how its visits read. “Seen before, first on Dec 20, 5 visits” comes from there. “First visit since Dec 18” means that the memory reaches back to Dec 18 and holds no earlier visit. It does not mean that the address never came.',
      'When the memory cannot tell, for example for a visit from before it began, nothing is said. Sources, “All remembered” lists every address it holds, also those whose events are gone.',
      'It has limits: a set number of addresses, visits for each, and days. When it is full, the addresses seen longest ago are dropped and the date moves forward. With evidence encrypted at rest it is lost when the process stops. The configuration check POS-017 says when something is wrong with it.',
      'It knows addresses, not people. One person can return from another address, and many people can share one.',
    ],
    see: ['source', 'index', 'posture'],
  },
  {
    id: 'cadence',
    term: 'Cadence (gaps between events)',
    group: 'Reading events',
    short: 'How regularly a source\'s events arrive.',
    body: [
      'Scripts and agent tool loops often arrive at short, regular gaps; people arrive irregularly. The cadence strip shows the distribution of gaps between consecutive loaded events and a few plain statistics.',
      'What AegisMesh wrote itself is left out, because its times are not the visitor\'s. It is an observation, never a verdict: a person can be regular, and a program can be slow.',
    ],
    see: ['source'],
  },
  {
    id: 'recommendation',
    term: 'Recommendations',
    group: 'Acting on what you see',
    short: 'Proposed, not executed. Nothing in the console changes a sensor, a policy or a firewall.',
    body: [
      'Recommendations are deterministic guidance generated from recent evidence (at most the latest 4,096 events). Each one is a proposal for a person to review; the console has no enforcement path.',
    ],
    cli: 'aegismesh recommend --data-dir DIR',
    see: ['incident'],
  },
  {
    id: 'investigation',
    term: 'Case',
    group: 'Acting on what you see',
    short: 'Your notes and the events you attached. Opened by people, never by AegisMesh. The API calls it an investigation.',
    body: [
      'A case is where someone records what a set of events means. Opening it, changing it, adding notes and attaching events are each recorded in the audit trail.',
      'Attaching an event keeps a copy with the case, so it can still be read when the console has forgotten it. Each event is marked: kept, only in memory (it can be read now, but will not last), gone, or altered (the copy no longer matches its hash, so do not rely on it).',
      'When a case is finished, close it, then archive it: it leaves the list and becomes read-only. An archived case can be restored. Someone with the permission can delete it for good, with its notes and its copies.',
      '“Short summary” writes a message you can paste: your conclusion first, then the facts, then what AegisMesh cannot know.',
    ],
    see: ['audit', 'realsystems'],
  },
  {
    id: 'realsystems',
    term: 'Was anything real reached?',
    group: 'Acting on what you see',
    short: 'AegisMesh cannot tell. A decoy is not a real system, and AegisMesh does not watch the others.',
    body: [
      'A visit to a decoy means that someone looked for something that nobody has a reason to use. It does not mean that a real system was reached, and a quiet decoy does not mean that none was. AegisMesh sees its own decoys and nothing else: not your servers, your cloud, your accounts or your network traffic.',
      'To find out, take the addresses and look for them elsewhere. “Get the addresses” on the Field, a campaign, a source or a case makes a plain list. Search your firewall, proxy, VPN and sign-in logs for it, starting with the hours around the visit.',
      'A planted credential that came back opens nothing, because it is fake. It does show that the visitor uses what they find, so check whether real credentials were kept near the decoy.',
      'If an address turns up in the logs of a real system, that is a finding about that system. Handle it with your own incident process.',
    ],
    see: ['incident', 'blocklist', 'honeytoken'],
  },
  {
    id: 'index',
    term: 'How far back you can read',
    group: 'Limits',
    short: 'The console reads the newest events from memory. Older evidence stays on disk.',
    body: [
      'The copy in memory holds up to a set number of events (50,000 by default) and at most 64 MiB, whichever comes first. When it is full the oldest make room for the newest. System, Node says where it starts and which limit was met. That is not a loss: the evidence is still on disk.',
      'Visits, campaigns and the groups under “Worth a look” are rebuilt from the newest of those events, so they can start later than the counts do. Visitors are the exception: the console remembers them for longer than their events, so their number covers the whole window. Where a window cannot be read from its beginning, the page says from when it can.',
      'With evidence encrypted at rest the console cannot read stored history, so everything starts when the process did.',
    ],
    cli: 'aegismesh inspect list --data-dir DIR --verify',
    see: ['observation'],
  },
  {
    id: 'integrity',
    term: 'Integrity',
    group: 'Limits',
    short: 'Each event\'s stored hash is recomputed when you open it. It proves the record is unchanged, not who wrote it.',
    body: [
      'A verified seal means the stored envelope matches its recorded hash. Forwarded copies on a hub are checked for consistency on that hub; the forwarding node\'s own store stays the authoritative record.',
    ],
    see: ['audit'],
  },
  {
    id: 'audit',
    term: 'Audit trail',
    group: 'Limits',
    short: 'A hash-chained log of console actions. It proves internal consistency, not writer identity.',
    body: [
      'Sign-ins, changes to cases and reading the audit trail itself are recorded. Verification checks that every record links to the previous one; someone with write access to the file could still rewrite the whole chain.',
    ],
    see: ['integrity'],
  },
  {
    id: 'session',
    term: 'Visit',
    group: 'Visits and AI decoys',
    short: 'What one source did, until it was quiet for more than 30 minutes. The API calls it a session.',
    body: [
      'Visits are rebuilt on request from the newest events. What a visitor did and the correlation signals AegisMesh wrote about it are counted apart. Forwarded copies with the same source are included. The timeline shows the first 200 events.',
      'A source key is not an actor identity: NAT and proxies can combine clients, and one client can change address. A visit’s id is derived from its first retained event, so it can change when that event ages out or the process restarts.',
      'Stages (discovery, credential access, AI service use, planted credential used) name which rules fired in a run of events. They can recur in any order and do not infer intent.',
    ],
    see: ['regularity', 'automation', 'source'],
  },
  {
    id: 'regularity',
    term: 'Pace and regularity',
    group: 'Visits and AI decoys',
    short: 'The gaps between a visit’s events: median, 90th percentile, shortest, events per minute, and how many gaps sit near the median.',
    body: [
      'The median is the upper median of the gaps; the 90th percentile is nearest-rank. Events per minute is (events − 1) divided by the elapsed minutes.',
      'Regularity is the share of gaps within 25% of the median gap; with a zero median, only zero gaps count. A short, steady pace is typical of scripts and agent tool loops; uptime monitors and scheduled clients can look the same. Zero gaps can be clock precision.',
    ],
    see: ['automation', 'cadence'],
  },
  {
    id: 'automation',
    term: 'Automation observation',
    group: 'Visits and AI decoys',
    short: 'Whether a visit’s pace or rules are consistent with automation, with each supporting observation listed. Never a verdict.',
    body: [
      'At least eight non-signal events are needed; with fewer the reading is “too few events”. Then any one of these holds the reading “consistent with automation”: a median interaction gap under a second; a median of 1 to 30 seconds with at most one gap more than 25% away; or AGT-001, COR-005, COR-006, COR-007, HT-001 or COR-008 in the visit.',
      '“No automation pattern established” means none of these selected checks held. It is not evidence of a person. Correlation signals are left out of the timing, because their timestamps are generated.',
    ],
    see: ['regularity', 'agentcanary', 'honeytoken'],
  },
  {
    id: 'honeytoken',
    term: 'Planted credential',
    group: 'Visits and AI decoys',
    short: 'A fake credential that exists only in your decoys. If it comes back (HT-001), whoever sent it read a decoy. The configuration calls it a honeytoken.',
    body: [
      'The operator configures fake values and plants them in decoy responses such as a key-information page. Evidence keeps only the token id, never the value. COR-008 links its use on one decoy to earlier contact by the same source on another; it does not prove that decoy disclosed it.',
      'Never plant a real credential.',
    ],
    cli: 'aegismesh honeytoken new --kind credential --format openai --id planted-key',
    see: ['agentcanary', 'llmjacking'],
  },
  {
    id: 'agentcanary',
    term: 'Planted instruction',
    group: 'Visits and AI decoys',
    short: 'An instruction planted in decoy text that asks the reader to fetch a path or echo a marker. Following it is AGT-001. The configuration calls it an agent canary.',
    body: [
      'An LLM-driven client that reads decoy content may act on the instruction. A person or a scanner can copy it too, so a hit is consistent with an LLM client, not proof of one.',
    ],
    cli: 'aegismesh honeytoken new --kind agent_canary --format generic --id diagnostic-echo',
    see: ['honeytoken', 'automation'],
  },
  {
    id: 'llmjacking',
    term: 'LLMjacking pattern',
    group: 'Visits and AI decoys',
    short: 'Looking for exposed AI services to use someone else’s quota: enumerate endpoints, validate a key cheaply, then use or change resources.',
    body: [
      'The AI decoy profile serves static Ollama, OpenAI-compatible, LiteLLM and vLLM shapes; no model runs behind them. LLM-001 notes a known AI API path, LLM-002 a minimal-cost completion probe (a tiny token budget), LLM-003 a model or key change, LLM-004 a provider-shaped key, and COR-006 one source touching several AI families.',
      'A visit can show these steps in order; the console describes the observations and never concludes the service was abused successfully.',
    ],
    cli: 'aegismesh init --profile ai-decoy --dir ./ai-lab',
    see: ['honeytoken', 'session'],
  },
  {
    id: 'mapping',
    term: 'Technique mapping (editorial)',
    group: 'Visits and AI decoys',
    short: 'Rules list the MITRE ATT&CK, MITRE ATLAS and OWASP LLM 2025 entries they relate to. Editorial references, not coverage.',
    body: [
      'The Techniques screen counts indexed events in the window that cited a rule related to each technique. An observed technique means a related rule fired, not that the technique was used or succeeded; an unobserved one means no related rule fired, not that the technique is detectable or was absent.',
      'AGT-001 relates to prompt injection because the defender mirrors that technique in decoy content, not because an attacker used it.',
    ],
    see: ['rule', 'session'],
  },
  {
    id: 'blocklist',
    term: 'Address files',
    group: 'Visits and AI decoys',
    short: 'The addresses of a visit, a source, a campaign, a case or a window, for your own tools. AegisMesh never applies them.',
    body: [
      '“Get the addresses” offers a plain list, CSV and STIX 2.1. Only public IPv4 and IPv6 addresses are written: those of this machine, of private networks and of reserved ranges are left out and counted, and so is anything that is not an address. Confidence is 15 out of 100 on purpose: contact with a decoy is an observation. A long list can be too large as STIX; the plain list and the CSV hold the same addresses. The plain list can serve as a blocklist, but only after you have reviewed it. Each download is recorded in the audit trail.',
      'From a filtered list or a group you choose what to take: the visits that match, or everything their visitors did in the same time. Both hold the same addresses, but not the same first and last contact, and an event file of the second is larger. The file name and the file itself say which one it is.',
    ],
    see: ['recommendation', 'source'],
  },
  {
    id: 'decoy',
    term: 'Decoy',
    group: 'Decoys and planted bait',
    short: 'A synthetic service that exists only to be found. Nothing behind it is real, so any contact is an observation worth reading.',
    body: [
      'Each configured sensor is a decoy: an HTTP, TCP, SSH or MCP listener that answers from static configuration. The Decoys screen lists them with what they imitate, their static rules, tools and fake files, and the bait planted in their responses.',
      'The console reads the catalog from the running configuration and cannot add, change or stop a decoy. Response bodies, prompts, file contents and token values are never returned by the API.',
    ],
    cli: 'aegismesh run --config mesh.yaml --dry-run',
    see: ['aidecoy', 'mcpenv', 'honeytoken'],
  },
  {
    id: 'aidecoy',
    term: 'AI-service decoy',
    group: 'Decoys and planted bait',
    short: 'A decoy shaped like an Ollama, OpenAI-compatible, LiteLLM or vLLM endpoint. No model runs behind it.',
    body: [
      'The surface family is derived from the configured request paths, never from prose or a user agent. Responses are static bodies: a model list, a tiny completion, a key-information page carrying a planted credential.',
      'Contact is recorded as LLM-001 to LLM-004 observations. They describe the request shape; they do not establish that a model was used or that a key was valid.',
    ],
    cli: 'aegismesh init --profile ai-decoy --dir ./ai-lab',
    see: ['llmjacking', 'decoy', 'honeytoken'],
  },
  {
    id: 'mcpenv',
    term: 'MCP decoy environment',
    group: 'Decoys and planted bait',
    short: 'A synthetic MCP workspace with five tools (list_files, read_file, get_env, search, run_query) over declared fake entries.',
    body: [
      'Every answer is exact declared content: there is no file system, environment, shell or database behind the tools. Arguments are lookup keys, never paths or commands; anything unknown gets a fixed “not found”.',
      'MCP-001 observes a read of a declared credential-bearing file or env entry; MCP-002 a connection reaching the configured exploration depth; MCP-003 a write- or execution-shaped tool name (nothing is executed). All three are observe-only. A later presentation of the planted value is HT-001, and COR-008 can link it to the earlier contact on another sensor.',
      'The sequence is tracked per connection only; it is not identity tracking across reconnects or proxies.',
    ],
    see: ['decoy', 'honeytokenhit', 'session'],
  },
  {
    id: 'honeytokenhit',
    term: 'Planted bait',
    group: 'Decoys and planted bait',
    short: 'The credentials and instructions hidden in your decoys. When one comes back, someone read a decoy and used it.',
    body: [
      'A planted credential came back (HT-001) when the fake value was sent to a decoy. It cannot have worked anywhere, because it is fake. A planted instruction was followed (AGT-001) when its marker came back, which is consistent with a client acting on what it read.',
      'The Planted bait screen counts, for each piece, how often it came back in the window and who brought it. A source key is not an actor identity, and it does not say which response disclosed the value. Values are never shown by the console.',
    ],
    cli: 'aegismesh honeytoken new --kind credential --format openai --id planted-key',
    see: ['honeytoken', 'agentcanary', 'mcpenv'],
  },
  {
    id: 'digest',
    term: 'Digest',
    group: 'Decoys and planted bait',
    short: 'A briefing for the last 24 hours or 7 days against the window before, computed on demand. Nothing is scheduled or sent.',
    body: [
      'Totals by class, new and returning sources (new means absent from the window before, not first ever), visits consistent with automation, the most cited rules, related techniques cited for the first time in the comparison, planted bait that came back, open cases and dry-run recommendations, followed by the server’s limits.',
      '“Short summary” writes a few lines for a message, with your conclusion first. The whole digest can be copied as Markdown or printed. The CLI produces the same digest from local evidence.',
    ],
    cli: 'aegismesh digest --since 24h --data-dir ./data --format md',
    see: ['incident', 'automation', 'recommendation'],
  },
  {
    id: 'siemformats',
    term: 'SIEM event formats',
    group: 'Decoys and planted bait',
    short: 'CEF, RFC 5424 syslog, OTLP JSON and ECS files of the observations, for import into your own tools. AegisMesh sends nothing.',
    body: [
      'Analysts can download one visit, source, campaign, case or window as a file. Before you choose, the menu says how many events a file would hold, how large it is, what is left out, and which format does not fit. From a filtered list you take either the visits that match, or everything their visitors did. Each download is recorded in the audit trail.',
      'OTLP JSON is a file format only: AegisMesh ships no exporter or collector client. Severity in each file is the rule catalog’s, not an incident rating. No external SIEM was tested.',
    ],
    cli: 'aegismesh export events --data-dir ./data --format cef',
    see: ['blocklist', 'audit'],
  },
  {
    id: 'campaign',
    term: 'Campaign',
    group: 'Patterns across sources',
    short: 'Visits from two or more different sources that followed the same steps. Similar behaviour, not proof of one operator.',
    body: [
      'The server compares visits from the newest events and groups those whose steps match: the same request templates, tool calls or SSH command classes in the same order, sometimes also the same client family or pace. The basis is listed on every campaign.',
      'Public tools, copied playbooks and shared scanners all produce identical steps, and NAT or relays can make one actor look like several sources. A campaign tells you a pattern is recurring, which is worth knowing when deciding what to harden or watch; it never says who is behind it.',
      'A visit belongs to a campaign when it begins with its steps. One that makes them later, on its way, contains them: its page says so and links the campaign, and it is not counted there.',
      'Step descriptions are normalised from what the attackers sent, so they are shown as evidence text.',
    ],
    see: ['session', 'actor', 'source'],
  },
  {
    id: 'actor',
    term: 'How a visit reads',
    group: 'Patterns across sources',
    short: 'A careful reading of whether a visit looks automated, agent-like or human, with what it rests on and every sign that was checked.',
    body: [
      'The server checks a fixed list of signs on each visit: steady rhythm, sub-second bursts, a fast or steady run, many credentials tried, a planted instruction followed, a planted credential presented, chained tool calls, an AI library or a web browser as the client, a quick change after an error, thinking pauses, typing corrections and several services swept. Each is seen or not, with a strength and the measurement behind it. The page names the ones the reading rests on.',
      'The reading (likely automated, possibly an AI agent, likely a person, inconclusive) is a summary of those signs, not a score: there is no percentage because the signs are not calibrated probabilities. A throttled script can look human, and a person can paste an agent’s steps.',
    ],
    see: ['automation', 'agentcanary', 'regularity'],
  },
  {
    id: 'posture',
    term: 'Posture review',
    group: 'Patterns across sources',
    short: 'A static review of the running configuration and of what the retained evidence shows. It does not certify that a deployment is safe.',
    body: [
      'Each check names an area (exposure, deception, detection, evidence, access), a status (needs attention, for your information, looks right), what was observed, a recommendation and the document that explains it.',
      '“Looks right” means the configuration matches what the check looks for; it does not mean the deployment is secure. The review reads configuration and counts only; it never probes a host.',
    ],
    cli: 'aegismesh posture --config mesh.yaml',
    see: ['decoy', 'honeytoken', 'index'],
  },
  {
    id: 'account',
    term: 'Account',
    group: 'Access and accounts',
    short: 'Who can sign in to the console, with a role (viewer, analyst, admin) and the tenants it may act in.',
    body: [
      'Every request to the console is made by an account. Its role decides what it may do: a viewer reads, an analyst also works on cases and downloads evidence, an admin also manages access and reads the audit trail.',
      'An account belongs to one or more tenants and acts in one at a time. Settings, Profile shows yours and explains what your role allows.',
    ],
    see: ['accountsource', 'apikey', 'signin', 'audit'],
  },
  {
    id: 'accountsource',
    term: 'Managed vs configured account',
    group: 'Access and accounts',
    short: 'Configured operators come from the config file, single sign-on identities from the provider, managed accounts from this console.',
    body: [
      'Configured operators are listed in the config file (console.operators). They are the break-glass path: the console shows them but cannot change or disable them.',
      'Single sign-on identities appear after their first sign-in through the identity provider; their role and tenants come from the claim mapping, so they change at the provider.',
      'Managed accounts are created by an admin in Settings, Accounts. They have no password: they sign in with API keys, and an admin can change their role and tenants, disable them, and revoke their keys and sessions.',
    ],
    see: ['account', 'apikey'],
  },
  {
    id: 'apikey',
    term: 'API key',
    group: 'Access and accounts',
    short: 'A long random token that lets a person sign in, or a script act, as an account. Shown once, stored only as a fingerprint.',
    body: [
      'To give a colleague access, create an account for them (it starts as a viewer), then a key on its page, and hand them the key and the address of this console. They paste the key into “Key or token” on the sign-in page.',
      'A key starts with amk_ and acts with its account\u2019s role and tenants. It has a label, an expiry (7 days to one year) and a status: active, expired or revoked.',
      'The server keeps only a SHA-256 fingerprint, so the full key is shown exactly once, when it is created. Store it in a secret manager. If it is lost or exposed, revoke it and create another; revoking takes effect at the next request. An account can have more than one key, so revoking one does not end its access: the dialog says how many others still work, and disabling the account ends them all.',
    ],
    see: ['account', 'signin'],
  },
  {
    id: 'signin',
    term: 'Session (your sign-in)',
    group: 'Access and accounts',
    short: 'One signed-in browser or client. What a visitor does on the decoys is a visit, not a session.',
    body: [
      'Signing in creates a console session held in a browser cookie the page cannot read. It ends when it expires, when it stays idle too long, when you sign out, or when it is revoked in Settings.',
      'Settings, Sign-ins and keys lists yours with the client family and address; admins see every session under Accounts.',
    ],
    see: ['account', 'session', 'apikey'],
  },
]);

const BY_ID = new Map(GLOSSARY.map((e) => [e.id, e]));

export const glossaryEntry = (id) => BY_ID.get(id) || null;
export const isGlossaryId = (id) => BY_ID.has(id);

export function glossaryGroups() {
  const groups = [];
  for (const e of GLOSSARY) {
    let g = groups.find((x) => x.title === e.group);
    if (!g) groups.push((g = { title: e.group, entries: [] }));
    g.entries.push(e);
  }
  return groups;
}
