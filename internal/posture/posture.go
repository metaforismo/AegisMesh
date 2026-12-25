// Package posture reviews a validated configuration snapshot and the retained
// evidence sample with fixed, deterministic checks. It is advisory: it reads
// value facts only, holds no secrets, performs no I/O and changes nothing.
// A clean review is not a security guarantee.
package posture

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Check statuses.
const (
	StatusAttention = "attention"
	StatusOK        = "ok"
	StatusInfo      = "info"
	// StatusAccepted marks an attention check whose risk an operator accepted until a date.
	StatusAccepted = "accepted"
)

// Check areas.
const (
	AreaExposure  = "exposure"
	AreaDeception = "deception"
	AreaDetection = "detection"
	AreaEvidence  = "evidence"
	AreaAccess    = "access"
)

// MaxListed caps identifiers named in one check detail.
const MaxListed = 10

const (
	docPosture     = "docs/ai-threat-detection.md#posture-review"
	docHoneytokens = "docs/ai-threat-detection.md#honeytokens-and-agent-markers"
	docDetection   = "docs/ai-threat-detection.md#detection-rules"
	docCorrelation = "docs/ai-threat-detection.md#correlation-rules"
	docMCP         = "docs/mcp-environments.md"
	docMemory      = "docs/architecture/console-api.md#visitor-memory-adr-0031"
	docEncryption  = "docs/evidence-encryption.md"
	docConsole     = "docs/architecture/console-api.md#transport-and-exposure"
	docAccounts    = "docs/architecture/console-api.md#accounts-access-and-settings-adr-0025"
	docRoles       = "docs/architecture/console-api.md#permissions-roles-and-editable-settings-adr-0026"
)

// Check is one deterministic finding about configuration or retained evidence.
type Check struct {
	ID             string `json:"id"`
	Area           string `json:"area"`
	Status         string `json:"status"`
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
	Doc            string `json:"doc"`
	// Accepted is the unexpired operator acceptance of this check, or null.
	Accepted *Acceptance `json:"accepted"`
}

// Acceptance is an operator's recorded acceptance of a check's risk.
type Acceptance struct {
	By     string `json:"by"`
	ByName string `json:"by_name"`
	Reason string `json:"reason"`
	Until  string `json:"until"`
}

// Summary counts checks by status; accepted attention checks count only as accepted.
type Summary struct {
	Attention int `json:"attention"`
	OK        int `json:"ok"`
	Info      int `json:"info"`
	Accepted  int `json:"accepted"`
}

// Report is the full review. Scope is "configuration_and_evidence" when the
// configuration belongs to the caller's tenant, otherwise "evidence_only".
type Report struct {
	GeneratedAt string  `json:"generated_at"`
	Scope       string  `json:"scope"`
	Summary     Summary `json:"summary"`
	Checks      []Check `json:"checks"`
	Disclaimer  string  `json:"disclaimer"`
	// Acceptances is "applied" when accepted risks were read and applied, or
	// "unavailable" when the reviewer could not read them (offline review
	// without readable console state).
	Acceptances string `json:"acceptances"`
}

// Acceptances values.
const (
	AcceptancesApplied     = "applied"
	AcceptancesUnavailable = "unavailable"
)

// Disclaimer is included verbatim in every report.
const Disclaimer = "Static review of the running configuration and of retained evidence; not a security guarantee or a complete audit."

// Sensor is a value fact about one configured decoy.
type Sensor struct {
	ID              string
	Kind            string
	Listen          string
	SurfaceFamilies []string
	MCPEnvironment  bool
	LLMFallback     bool
	BodyFiles       bool
}

// Token is a honeytoken identifier, kind and whether inline planting was found.
type Token struct {
	ID      string
	Kind    string
	Planted bool
}

// Facts is a secret-free snapshot of the validated configuration.
type Facts struct {
	Sensors               []Sensor
	Honeytokens           []Token
	ConsoleEnabled        bool
	ConsoleListen         string
	ConsoleTLS            bool
	TokenLogin            bool
	OIDC                  bool
	OperatorRoles         map[string]int
	AllowPublicBind       bool
	AllowPrivilegedPorts  bool
	AllowPrivateLLMEgress bool
	LLMProvider           string
	LLMEndpointLoopback   bool
	DetectionEnabled      bool
	DetectionDisabled     []string
	Actions               map[string]string
	CorrelationEnabled    bool
	CorrelationDisabled   []string
	Webhook               bool
	FleetForwarding       bool
	FleetHubCAPinned      bool
	EncryptionAtRest      bool
	// ClassicEvidenceKey is true when the encryption recipient is an X25519 key.
	ClassicEvidenceKey bool
	// ManagedKnown is true when the console account store was read (never offline);
	// ManagedAdmins then counts managed admins that can sign in to the local tenant.
	ManagedKnown  bool
	ManagedAdmins int
	// ManagedRoles counts the managed people who can sign in to the local
	// tenant by role: admin, analyst, viewer, or custom for a narrower custom
	// role. Custom roles that administer accounts count as admin.
	ManagedRoles map[string]int
	// SettingsEditing is the configured console.settings_editing mode.
	SettingsEditing string
	// SettingsManagers names the roles granting settings.manage (live review only).
	SettingsManagers []string
	// ServiceGrants names active service accounts holding a high-risk
	// permission through a custom role; ServiceAdmins counts service accounts
	// holding the built-in admin role (live review only).
	ServiceGrants []string
	ServiceAdmins int
	// OverlayIgnored lists overlay keys ignored at startup because they no
	// longer validate; OverlayProblem says why the overlay could not be loaded.
	OverlayIgnored []string
	OverlayProblem string
}

// Evidence summarises the retained analysis sample. Available=false means
// evidence-based checks report Reason instead of a result.
type Evidence struct {
	Available    bool
	Reason       string
	Scanned      int
	Limit        int
	Truncated    bool
	SensorEvents map[string]int
	TokenHits    map[string]int
	// Memory describes the console's visitor memory; nil means not looked at.
	Memory *Memory
}

// Memory is what the console's visitor memory says about itself.
type Memory struct {
	// Counting is false when it is turned off.
	Counting bool
	// Saved reports that it is kept across restarts.
	Saved bool
	// Problem is a fixed reason code of something an operator must look at, or "".
	Problem string
	// Full reports that a limit, and nothing older, decides how far it reaches.
	Full          bool
	Sources       int
	CompleteSince string
}

// Evaluate runs every applicable check in ID order. facts==nil means the
// configuration belongs to another tenant: only evidence checks that need no
// configuration are returned.
func Evaluate(facts *Facts, evidence Evidence, now time.Time) Report {
	r := Report{GeneratedAt: now.UTC().Format(time.RFC3339Nano), Scope: "configuration_and_evidence", Checks: []Check{},
		Disclaimer: Disclaimer, Acceptances: AcceptancesUnavailable}
	var checks []func(*Facts, Evidence) Check
	if facts == nil {
		r.Scope = "evidence_only"
		checks = []func(*Facts, Evidence) Check{checkSampleSaturation}
	} else {
		checks = allChecks
	}
	for _, check := range checks {
		c := check(facts, evidence)
		if c.Status == StatusOK {
			c.Recommendation = ""
		}
		r.Checks = append(r.Checks, c)
		switch c.Status {
		case StatusAttention:
			r.Summary.Attention++
		case StatusOK:
			r.Summary.OK++
		default:
			r.Summary.Info++
		}
	}
	return r
}

var allChecks = []func(*Facts, Evidence) Check{
	checkSensorExposure, checkSecurityOptIns, checkConsoleExposure, checkLLMForwarding, checkEvidenceEgress,
	checkRoleSeparation, checkHoneytokens, checkAgentCanary, checkPlanting, checkTokenObservations,
	checkAISurface, checkMCPEnvironment, checkDetection, checkCorrelation, checkActions,
	checkSilentSensors, checkSampleSaturation, checkEncryption, checkBreakGlass,
	checkSettingsEditing, checkServiceGrants, checkSettingsOverlay,
}

// IDs returns the ids of every check a configuration review can report.
func IDs() []string {
	ids := []string{}
	for _, check := range allChecks {
		ids = append(ids, check(&Facts{}, Evidence{}).ID)
	}
	return ids
}

// Accept applies unexpired acceptances (keyed by check id) to a report: an
// attention check that is accepted reports status "accepted" and the summary
// counts it as accepted instead of attention. Acceptances of checks that no
// longer need attention are shown but change nothing.
func Accept(r Report, accepted map[string]Acceptance) Report {
	r.Acceptances = AcceptancesApplied
	r.Summary = Summary{}
	checks := make([]Check, 0, len(r.Checks))
	for _, c := range r.Checks {
		if acceptance, ok := accepted[c.ID]; ok {
			copied := acceptance
			c.Accepted = &copied
			if c.Status == StatusAttention {
				c.Status = StatusAccepted
			}
		}
		switch c.Status {
		case StatusAttention:
			r.Summary.Attention++
		case StatusOK:
			r.Summary.OK++
		case StatusAccepted:
			r.Summary.Accepted++
		default:
			r.Summary.Info++
		}
		checks = append(checks, c)
	}
	r.Checks = checks
	return r
}

// Public reports whether a listen authority binds beyond loopback.
func Public(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

func list(values []string) string {
	sorted := append([]string{}, values...)
	sort.Strings(sorted)
	if len(sorted) > MaxListed {
		return strings.Join(sorted[:MaxListed], ", ") + fmt.Sprintf(" and %d more", len(sorted)-MaxListed)
	}
	return strings.Join(sorted, ", ")
}

func checkSensorExposure(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-001", Area: AreaExposure, Title: "Decoys reachable beyond loopback", Doc: docPosture}
	public := []string{}
	for _, s := range f.Sensors {
		if Public(s.Listen) {
			public = append(public, s.ID+" ("+s.Listen+")")
		}
	}
	if len(public) == 0 {
		c.Status, c.Detail = StatusOK, fmt.Sprintf("All %d sensor(s) bind to loopback; only local clients can reach them.", len(f.Sensors))
		return c
	}
	c.Status = StatusInfo
	c.Detail = fmt.Sprintf("%d of %d sensor(s) bind beyond loopback: %s. That is how a decoy meets real attackers, and it also means anything on those networks can reach it.", len(public), len(f.Sensors), list(public))
	c.Recommendation = "Confirm these decoys sit on networks with no production assets or credentials, and that firewall rules match the intended exposure."
	return c
}

func checkSecurityOptIns(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-002", Area: AreaExposure, Title: "Relaxed safety opt-ins", Doc: docPosture}
	set := []string{}
	for _, opt := range []struct {
		name string
		on   bool
	}{{"security.allow_public_bind", f.AllowPublicBind}, {"security.allow_privileged_ports", f.AllowPrivilegedPorts}, {"security.allow_private_llm_egress", f.AllowPrivateLLMEgress}} {
		if opt.on {
			set = append(set, opt.name)
		}
	}
	if len(set) == 0 {
		c.Status, c.Detail = StatusOK, "No safety opt-in is relaxed; loopback binding, unprivileged ports and public-only LLM egress remain enforced."
		return c
	}
	c.Status = StatusInfo
	c.Detail = "Opt-ins set: " + strings.Join(set, ", ") + "."
	c.Recommendation = "Keep each opt-in only while the deployment needs it; it widens what a configuration mistake can expose."
	return c
}

func checkConsoleExposure(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-003", Area: AreaExposure, Title: "Console listener exposure", Doc: docConsole}
	switch {
	case !f.ConsoleEnabled:
		c.Status, c.Detail = StatusOK, "The operator console is disabled."
	case !Public(f.ConsoleListen):
		c.Status, c.Detail = StatusOK, "The console binds to loopback ("+f.ConsoleListen+")."
	case f.ConsoleTLS:
		c.Status = StatusInfo
		c.Detail = "The console binds beyond loopback (" + f.ConsoleListen + ") with TLS, as validation requires."
		c.Recommendation = "Restrict which networks can reach the console; it serves evidence that includes attacker-supplied text."
	default:
		c.Status = StatusAttention
		c.Detail = "The console binds beyond loopback (" + f.ConsoleListen + ") without TLS."
		c.Recommendation = "Configure console.tls_cert_file and console.tls_key_file, or bind the console to loopback."
	}
	return c
}

func checkLLMForwarding(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-004", Area: AreaExposure, Title: "Attacker input sent to an LLM provider", Doc: docPosture}
	fallback := []string{}
	for _, s := range f.Sensors {
		if s.LLMFallback {
			fallback = append(fallback, s.ID)
		}
	}
	switch {
	case f.LLMProvider == "" || f.LLMProvider == "local" || len(fallback) == 0:
		c.Status, c.Detail = StatusOK, "No sensor forwards attacker input to a model provider (provider: "+providerName(f.LLMProvider)+", fallback sensors: "+fmt.Sprint(len(fallback))+")."
	case f.LLMEndpointLoopback:
		c.Status = StatusInfo
		c.Detail = "Sensors " + list(fallback) + " send attacker-controlled prompts to a loopback " + f.LLMProvider + " endpoint."
		c.Recommendation = "Treat that model as exposed to prompt injection; give it no tools, data or credentials."
	default:
		c.Status = StatusAttention
		c.Detail = "Sensors " + list(fallback) + " send attacker-controlled prompts to a " + f.LLMProvider + " endpoint beyond loopback."
		c.Recommendation = "Prefer the local deterministic provider; otherwise accept that attackers can spend provider quota and that their text leaves this host."
	}
	return c
}

func providerName(p string) string {
	if p == "" {
		return "local"
	}
	return p
}

func checkEvidenceEgress(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-005", Area: AreaExposure, Title: "Evidence copies leaving this host", Doc: docPosture}
	channels := []string{}
	if f.Webhook {
		channels = append(channels, "webhook delivery")
	}
	if f.FleetForwarding {
		channels = append(channels, "fleet evidence forwarding")
	}
	if len(channels) == 0 {
		c.Status, c.Detail = StatusOK, "No webhook or fleet forwarding is configured; evidence stays on this host."
		return c
	}
	c.Status = StatusInfo
	c.Detail = "Enabled: " + strings.Join(channels, ", ") + "."
	if f.FleetForwarding && !f.FleetHubCAPinned {
		c.Detail += " The fleet hub is authenticated by system trust roots only (no fleet.agent.hub_ca_file)."
	}
	c.Recommendation = "Make sure the receiving systems are allowed to hold attacker-supplied, redacted evidence and are access controlled."
	return c
}

func checkRoleSeparation(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-006", Area: AreaAccess, Title: "Operator role separation", Doc: docConsole}
	if !f.ConsoleEnabled {
		c.Status, c.Detail = StatusInfo, "The console is disabled; operator roles were not evaluated."
		return c
	}
	total, managed := 0, 0
	for _, n := range f.OperatorRoles {
		total += n
	}
	for _, n := range f.ManagedRoles {
		managed += n
	}
	total += managed
	roles := func(role string) int { return f.OperatorRoles[role] + f.ManagedRoles[role] }
	nonAdmin := roles("viewer") + roles("analyst") + roles("custom")
	source := fmt.Sprintf("%d managed in the console", managed)
	if !f.ManagedKnown {
		source = "accounts managed in the console were not evaluated"
	}
	detail := fmt.Sprintf("%d token operator(s): %d admin, %d analyst, %d viewer", total, roles("admin"), roles("analyst"), roles("viewer"))
	if n := roles("custom"); n > 0 {
		detail += fmt.Sprintf(", %d with a custom role", n)
	}
	detail += fmt.Sprintf(" (%s); OIDC %s.", source, map[bool]string{true: "enabled", false: "disabled"}[f.OIDC])
	switch {
	case f.TokenLogin && total > 0 && nonAdmin == 0:
		c.Status, c.Detail = StatusAttention, detail+" Every token operator is an administrator."
		c.Recommendation = "Give day-to-day readers a viewer or analyst account with its own key, in the console or as a config-file operator, and keep admin for administration."
	case f.TokenLogin && total == 1 && !f.OIDC:
		c.Status, c.Detail = StatusAttention, detail+" A single shared token cannot be attributed in the audit trail."
		c.Recommendation = "Issue one token per operator so audit entries name a person."
	default:
		c.Status, c.Detail = StatusOK, detail
	}
	return c
}

func checkHoneytokens(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-007", Area: AreaDeception, Title: "Honeytokens configured", Doc: docHoneytokens}
	if len(f.Honeytokens) == 0 {
		c.Status, c.Detail = StatusAttention, "No honeytokens are configured, so a replayed decoy credential cannot be recognised (HT-001, COR-008)."
		c.Recommendation = "Generate markers with 'aegismesh honeytoken new' and plant them in decoy responses."
		return c
	}
	c.Status, c.Detail = StatusOK, fmt.Sprintf("%d honeytoken(s) configured.", len(f.Honeytokens))
	return c
}

func checkAgentCanary(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-008", Area: AreaDeception, Title: "Agent canary marker", Doc: docHoneytokens}
	count := 0
	for _, t := range f.Honeytokens {
		if t.Kind == "agent_canary" {
			count++
		}
	}
	switch {
	case len(f.Honeytokens) == 0:
		c.Status, c.Detail = StatusInfo, "No honeytokens are configured (see POS-007), so no agent canary exists."
		c.Recommendation = "Add an agent_canary marker; following it is the strongest AI-agent signal (AGT-001)."
	case count == 0:
		c.Status, c.Detail = StatusAttention, "Honeytokens exist but none has kind agent_canary, so AGT-001 cannot fire."
		c.Recommendation = "Add an agent_canary marker to decoy content that only an instruction-following client would act on."
	default:
		c.Status, c.Detail = StatusOK, fmt.Sprintf("%d agent_canary marker(s) configured.", count)
	}
	return c
}

func checkPlanting(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-009", Area: AreaDeception, Title: "Honeytokens planted in decoy content", Doc: docHoneytokens}
	if len(f.Honeytokens) == 0 {
		c.Status, c.Detail = StatusInfo, "No honeytokens are configured (see POS-007)."
		return c
	}
	unplanted := []string{}
	for _, t := range f.Honeytokens {
		if !t.Planted {
			unplanted = append(unplanted, t.ID)
		}
	}
	if len(unplanted) == 0 {
		c.Status, c.Detail = StatusOK, "Every honeytoken appears in inline decoy content."
		return c
	}
	bodyFiles := false
	for _, s := range f.Sensors {
		bodyFiles = bodyFiles || s.BodyFiles
	}
	c.Status = StatusAttention
	c.Detail = "Not found in any inline decoy response, banner, tool, resource or prompt: " + list(unplanted) + "."
	if bodyFiles {
		c.Detail += " Some sensors serve body_file content, which this review does not read; markers planted there are not detected."
	}
	c.Recommendation = "Place each marker where a client can retrieve it, otherwise it can only be presented by someone who already holds it."
	return c
}

func checkTokenObservations(f *Facts, e Evidence) Check {
	c := Check{ID: "POS-010", Area: AreaDeception, Title: "Honeytokens seen in retained evidence", Doc: docHoneytokens}
	switch {
	case len(f.Honeytokens) == 0:
		c.Status, c.Detail = StatusInfo, "No honeytokens are configured (see POS-007)."
	case !e.Available:
		c.Status, c.Detail = StatusInfo, "Not evaluated: "+e.Reason
	default:
		seen := []string{}
		for _, t := range f.Honeytokens {
			if e.TokenHits[t.ID] > 0 {
				seen = append(seen, t.ID)
			}
		}
		c.Status = StatusInfo
		if len(seen) == 0 {
			c.Detail = fmt.Sprintf("None of %d honeytoken(s) appears in the %d retained events examined. This is normal on a quiet deployment.", len(f.Honeytokens), e.Scanned)
			c.Recommendation = "No action needed; if decoys see traffic but markers never return, check they are reachable (POS-009)."
		} else {
			c.Status, c.Detail = StatusOK, "Observed in retained evidence: "+list(seen)+"."
		}
	}
	return c
}

func checkAISurface(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-011", Area: AreaDeception, Title: "AI decoy surface", Doc: docPosture}
	surfaces := []string{}
	for _, s := range f.Sensors {
		if s.Kind == "mcp" {
			surfaces = append(surfaces, s.ID+" (mcp)")
			continue
		}
		for _, family := range s.SurfaceFamilies {
			if family != s.Kind {
				surfaces = append(surfaces, s.ID+" ("+family+")")
			}
		}
	}
	if len(surfaces) == 0 {
		c.Status, c.Detail = StatusAttention, "No sensor presents an AI service or MCP surface, so AI-specific probing has nothing to interact with."
		c.Recommendation = "Add an AI decoy (for example 'aegismesh init --profile ai-decoy') or an MCP sensor."
		return c
	}
	c.Status, c.Detail = StatusOK, "AI surfaces configured: "+list(surfaces)+"."
	return c
}

func checkMCPEnvironment(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-012", Area: AreaDeception, Title: "MCP synthetic environment", Doc: docMCP}
	mcp, bare := 0, []string{}
	for _, s := range f.Sensors {
		if s.Kind == "mcp" {
			mcp++
			if !s.MCPEnvironment {
				bare = append(bare, s.ID)
			}
		}
	}
	switch {
	case mcp == 0:
		c.Status, c.Detail = StatusInfo, "No MCP sensor is configured."
	case len(bare) == 0:
		c.Status, c.Detail = StatusOK, fmt.Sprintf("All %d MCP sensor(s) serve a synthetic environment.", mcp)
	default:
		c.Status = StatusInfo
		c.Detail = "MCP sensors without a synthetic environment: " + list(bare) + ". Agents see only the static tools, so multi-step tool chains are less likely to be observed."
		c.Recommendation = "Add an environment with fake files and planted markers to observe multi-step agent behaviour."
	}
	return c
}

func checkDetection(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-013", Area: AreaDetection, Title: "Detection engine and rules", Doc: docDetection}
	switch {
	case !f.DetectionEnabled:
		c.Status, c.Detail = StatusAttention, "Detection is disabled; interactions are stored without findings."
		c.Recommendation = "Remove detection.enabled: false unless this node is a pure capture decoy."
	case len(f.DetectionDisabled) > 0:
		c.Status, c.Detail = StatusInfo, "Detection is enabled with rules disabled: "+list(f.DetectionDisabled)+"."
		c.Recommendation = "Confirm each disabled rule is intentional; disabled rules leave gaps in sessions, campaigns and actor signals."
	default:
		c.Status, c.Detail = StatusOK, "Detection is enabled with every rule active."
	}
	return c
}

func checkCorrelation(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-014", Area: AreaDetection, Title: "Correlation engine and rules", Doc: docCorrelation}
	switch {
	case !f.CorrelationEnabled:
		c.Status, c.Detail = StatusAttention, "Correlation is disabled, so cross-sensor signals (COR-001..COR-008) such as cadence and credential replay are never produced."
		c.Recommendation = "Set correlation.enabled: true."
	case len(f.CorrelationDisabled) > 0:
		c.Status, c.Detail = StatusInfo, "Correlation is enabled with rules disabled: "+list(f.CorrelationDisabled)+"."
		c.Recommendation = "Confirm each disabled rule is intentional."
	default:
		c.Status, c.Detail = StatusOK, "Correlation is enabled with every rule active."
	}
	return c
}

func checkActions(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-015", Area: AreaDetection, Title: "Detection actions change decoy responses", Doc: docDetection}
	changed := []string{}
	for _, severity := range []string{"info", "low", "medium", "high"} {
		switch action := f.Actions[severity]; action {
		case "throttle", "isolate", "refuse":
			changed = append(changed, severity+"="+action)
		}
	}
	if len(changed) == 0 {
		c.Status, c.Detail = StatusOK, "Every severity maps to observe or tag; decoy responses do not change when rules fire."
		return c
	}
	c.Status = StatusInfo
	c.Detail = "Decoy responses change when rules fire (" + strings.Join(changed, ", ") + "). These actions affect only the decoy, never other systems, but an adaptive client can notice the change."
	c.Recommendation = "Use observe for severities where staying convincing matters more than slowing the client."
	return c
}

func checkSilentSensors(f *Facts, e Evidence) Check {
	c := Check{ID: "POS-016", Area: AreaEvidence, Title: "Sensors without retained observations", Doc: docPosture}
	if !e.Available {
		c.Status, c.Detail = StatusInfo, "Not evaluated: "+e.Reason
		return c
	}
	silent := []string{}
	for _, s := range f.Sensors {
		if e.SensorEvents[s.ID] == 0 {
			silent = append(silent, s.ID)
		}
	}
	if len(silent) == 0 {
		c.Status, c.Detail = StatusOK, fmt.Sprintf("Every configured sensor has observations among the %d retained events examined.", e.Scanned)
		return c
	}
	c.Status = StatusInfo
	c.Detail = fmt.Sprintf("No observations among the %d retained events examined: %s. A quiet decoy is not a fault.", e.Scanned, list(silent))
	c.Recommendation = "If traffic was expected, check the listener is reachable from where attackers would come from."
	return c
}

// checkSampleSaturation reports what the bounded sample leaves out and whether
// the visitor memory makes up for it. A full sample is normal on a busy node and
// needs nobody's attention by itself; a memory that cannot be kept does.
func checkSampleSaturation(_ *Facts, e Evidence) Check {
	c := Check{ID: "POS-017", Area: AreaEvidence, Title: "Reach of visits, campaigns and first sightings", Doc: docMemory}
	if !e.Available {
		c.Status, c.Detail = StatusInfo, "Not evaluated: "+e.Reason
		return c
	}
	sample := fmt.Sprintf("%d retained event(s) fit within the %d-event analysis sample.", e.Scanned, e.Limit)
	if e.Truncated {
		sample = fmt.Sprintf("Visits, campaigns and readings are computed from the newest %d events.", e.Limit)
	}
	m := e.Memory
	switch {
	case m == nil && !e.Truncated:
		c.Status, c.Detail = StatusOK, sample
	case m == nil:
		c.Status = StatusInfo
		c.Detail = sample + " Whether older visits are remembered was not evaluated here; the running console reports it."
		c.Recommendation = keepEvidence
	case m.Problem != "":
		c.Status = StatusAttention
		c.Detail = sample + " The visitor memory, which remembers older visits, " + memoryProblem(m.Problem) + "."
		c.Recommendation = memoryAdvice(m.Problem)
	case !m.Counting && !e.Truncated:
		c.Status, c.Detail = StatusOK, sample+" The visitor memory is turned off (console.visitor_memory_days: -1)."
	case !m.Counting:
		c.Status = StatusInfo
		c.Detail = sample + " The visitor memory is turned off (console.visitor_memory_days: -1), so older visits are missing from first sightings and visit counts."
		c.Recommendation = keepEvidence + " Remove the setting if operators need to know whether an address was seen before."
	case !m.Saved:
		c.Status = StatusInfo
		c.Detail = fmt.Sprintf("%s The visitor memory covers events since %s and ends with the process: with encrypted evidence no plaintext summary is written.", sample, m.CompleteSince)
	case m.Full:
		c.Status = StatusInfo
		c.Detail = fmt.Sprintf("%s The visitor memory is full (%d addresses) and has dropped some; it is complete only since %s. Addresses that matched a rule are dropped last.", sample, m.Sources, m.CompleteSince)
	default:
		c.Status = StatusOK
		c.Detail = fmt.Sprintf("%s Older visits are remembered as a summary per address: %d addresses, complete since %s.", sample, m.Sources, m.CompleteSince)
	}
	return c
}

const keepEvidence = "Keep the evidence: older events are still in the stored files ('aegismesh inspect') and, as far as the index reaches, in the event list. Read counts of visits and campaigns together with the period they cover."

func memoryProblem(reason string) string {
	switch reason {
	case "file_newer":
		return "was written by a newer version and is not used; it is counted from the stored evidence at every start and not saved"
	case "file_damaged":
		return "could not be read; it is counted from the stored evidence at every start and not saved"
	case "disk_low":
		return "is not being saved because free disk space is below storage.min_free_bytes"
	case "files_not_deleted":
		return "should not be on disk with the current settings, but its files could not be deleted"
	}
	return "could not be saved"
}

func memoryAdvice(reason string) string {
	const files = "the visitors directory in the tenant's console state directory"
	switch reason {
	case "file_newer":
		return "Run the newer version again, or move away " + files + " and restart: the memory is then rebuilt from the evidence still stored."
	case "file_damaged":
		return "Move away " + files + " and restart: the memory is then rebuilt from the evidence still stored. What it knew of deleted evidence is lost unless a backup is restored."
	case "disk_low":
		return "Free disk space. Nothing is lost while the process runs, and stored events are counted again after a restart."
	case "files_not_deleted":
		return "Check the service log and delete " + files + " by hand."
	}
	return "Check the service log and the permissions of " + files + "."
}

func checkBreakGlass(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-019", Area: AreaAccess, Title: "Break-glass administrator", Doc: docAccounts}
	configAdmins := 0
	if f.TokenLogin {
		configAdmins = f.OperatorRoles["admin"]
	}
	managed := "managed accounts were not evaluated (offline review)"
	if f.ManagedKnown {
		managed = fmt.Sprintf("%d managed admin account(s) can sign in", f.ManagedAdmins)
	}
	switch {
	case !f.ConsoleEnabled:
		c.Status, c.Detail = StatusInfo, "The console is disabled; administrator access was not evaluated."
	case configAdmins > 0:
		c.Status = StatusOK
		c.Detail = fmt.Sprintf("%d config-file admin token(s) can sign in independently of managed accounts and SSO; %s.", configAdmins, managed)
	default:
		c.Status = StatusInfo
		c.Detail = "No config-file admin token can sign in, so recovery depends on " + map[bool]string{true: "OIDC role mapping and ", false: ""}[f.OIDC] + "managed accounts; " + managed + "."
		c.Recommendation = "Keep one config-file admin operator (console.operators) with its token stored offline as break-glass access."
	}
	return c
}

func checkEncryption(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-018", Area: AreaEvidence, Title: "Evidence encryption at rest", Doc: docEncryption}
	switch {
	case f.EncryptionAtRest && f.ClassicEvidenceKey:
		c.Status = StatusInfo
		c.Detail = "New evidence is encrypted to a classic age X25519 key. age 1.4.0 calls these keys legacy: files encrypted to them now could become decryptable in the future."
		c.Recommendation = "Generate a key with age-keygen 1.4.0 or later, set its age1pq1... public key as storage.encryption.recipient and restart. Keep the old identity: segments already written are not re-encrypted."
		return c
	case f.EncryptionAtRest:
		c.Status, c.Detail = StatusOK, "New evidence is encrypted to an age post-quantum key. Segments written under an earlier key keep that key; this review does not look for them."
		return c
	}
	c.Status = StatusInfo
	c.Detail = "Evidence is stored unencrypted; it is redacted but still holds attacker-supplied text and source addresses."
	c.Recommendation = "Enable storage.encryption if the data directory is backed up or shared."
	return c
}

func checkSettingsEditing(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-020", Area: AreaAccess, Title: "Console settings editing", Doc: docRoles}
	switch {
	case !f.ConsoleEnabled:
		c.Status, c.Detail = StatusInfo, "The console is disabled; settings editing was not evaluated."
	case f.SettingsEditing != "console":
		c.Status, c.Detail = StatusOK, "console.settings_editing is off: the console cannot change any setting or accept posture risks."
	default:
		who := "principals whose role grants settings.manage"
		if len(f.SettingsManagers) > 0 {
			who += " (roles: " + list(f.SettingsManagers) + ")"
		}
		c.Status = StatusInfo
		c.Detail = "console.settings_editing is console: " + who + " can change session lifetime, idle timeout, " +
			"API key lifetimes, sign-in banner, organization name and default window, and accept posture risks. " +
			"Changes are stored in the console state directory, audited, and never written to the config file."
		c.Recommendation = "Grant settings.manage only to administrators, review /api/v1/admin/settings/history, and set settings_editing: off when the file should be the only source."
	}
	return c
}

func checkServiceGrants(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-021", Area: AreaAccess, Title: "Service accounts with high-risk permissions", Doc: docRoles}
	switch {
	case !f.ConsoleEnabled:
		c.Status, c.Detail = StatusInfo, "The console is disabled; service accounts were not evaluated."
	case !f.ManagedKnown:
		c.Status, c.Detail = StatusInfo, "Managed accounts were not evaluated (offline review)."
	case len(f.ServiceGrants) > 0:
		c.Status = StatusAttention
		c.Detail = "Service accounts holding a high-risk permission (accounts, roles, sessions, settings or fleet management) through a custom role: " + list(f.ServiceGrants) + "."
		c.Recommendation = "Give integrations the narrowest role that works; a leaked service key with these permissions can change who has access."
	case f.ServiceAdmins > 0:
		c.Status = StatusInfo
		c.Detail = fmt.Sprintf("No custom role grants a service account high-risk permissions; %d service account(s) hold the built-in admin role.", f.ServiceAdmins)
		c.Recommendation = "Prefer a custom role without administration permissions for integrations."
	default:
		c.Status, c.Detail = StatusOK, "No service account holds a high-risk permission."
	}
	return c
}

func checkSettingsOverlay(f *Facts, _ Evidence) Check {
	c := Check{ID: "POS-022", Area: AreaAccess, Title: "Console settings overlay", Doc: docRoles}
	switch {
	case !f.ConsoleEnabled || f.SettingsEditing != "console":
		c.Status, c.Detail = StatusOK, "Settings editing is off; the configuration file is the only source of settings."
	case !f.ManagedKnown:
		c.Status, c.Detail = StatusInfo, "The settings overlay was not evaluated (offline review)."
	case f.OverlayProblem != "":
		c.Status = StatusAttention
		c.Detail = "The settings overlay is not applied and not written: " + f.OverlayProblem + ". File values are in effect."
		c.Recommendation = "Inspect settings.json in the console state directory, restore or move it aside, and restart."
	case len(f.OverlayIgnored) > 0:
		c.Status = StatusAttention
		c.Detail = "Stored overrides that no longer validate were ignored at startup; file values apply instead: " + list(f.OverlayIgnored) + "."
		c.Recommendation = "Set the values again in the console or revert them to the file value."
	default:
		c.Status, c.Detail = StatusOK, "Every stored override validated and is applied."
	}
	return c
}
