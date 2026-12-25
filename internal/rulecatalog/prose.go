package rulecatalog

import "github.com/metaforismo/aegismesh/internal/detect"

// Prose says what a rule saw and what to check next, for a reader who does not
// know the rules. It is fixed text; no observed text supplies these fields.
var prose = map[string][2]string{
	"PI-001":  {"A request tried to make an AI system ignore its instructions.", "Open the event and read the request. If nobody in your team is testing AI systems, treat it as an attempt and look at what else this address did."},
	"PI-002":  {"A request contained characters that people cannot see but an AI model can read.", "Open the event and read the preview. Hidden characters can also come from copied text, so look at what the rest of the visit did."},
	"EXF-001": {"A request asked for passwords, keys or environment settings.", "Check whether this address used a planted credential later. What the decoy gave out is fake; no real secret left it."},
	"ESC-001": {"A request asked for a tool with more power than it was offered.", "Look at which tool was asked for and what the decoy answered. If you run a real service with a tool of that name, check who may use it."},
	"OBS-001": {"A request contained a large block of encoded text.", "Look at the size and at what the request was for. Do not decode it on a machine you care about."},
	"RES-001": {"The request was too large to be checked in full.", "Remember that only the beginning was checked, so other findings can be missing. Look at the other requests of this address."},
	"LLM-001": {"Someone looked for an AI service.", "Check which other services this address tried. If you run AI services yourself, make sure they are not open to the Internet."},
	"LLM-002": {"Someone sent a very short test prompt to see whether an AI model answers.", "Check whether this is one of your own health checks. If not, make sure your real AI services need a sign-in."},
	"LLM-003": {"Someone tried to manage an AI service, for example to list, load or delete models.", "Nothing was changed: the decoy only pretends. If you run such a service, make sure its management is not open to the Internet."},
	"LLM-004": {"Someone presented a key that looks like one of an AI provider.", "It may be a real key stolen from somebody. AegisMesh does not keep it. If your team uses that provider, check there for use you do not recognize."},
	"HT-001":  {"Someone used a planted credential.", "Look up where this credential was planted: whoever used it had been there or got it from someone who had. It is fake and opens nothing real, but search your own sign-in logs for the same address."},
	"AGT-001": {"Someone followed an instruction that was planted for AI agents.", "Read the visit from its start to see where the instruction was picked up. People rarely follow such text, so an automated agent is likely, but this does not prove it."},
	"MCP-001": {"Someone asked the decoy workspace for a file that holds a planted credential.", "Watch for the credential being used: that shows up as HT-001, or as COR-008 when it is used in several places."},
	"MCP-002": {"A connection explored much of the decoy workspace.", "Look at the order and speed of the steps. Many steps alone do not tell a person from a program."},
	"MCP-003": {"Someone asked for a tool that writes files or runs commands.", "Nothing was written or run: the decoy has no such tool. If you offer real tools to AI agents, check which of them can change something."},
	"PRB-001": {"Someone asked for a file that often holds secrets, such as .env.", "Check that your own web servers do not serve this path. Then see whether this address used a planted credential later."},
	"TRV-001": {"Someone tried to leave the web folder to reach other files.", "No file was read. Check that your own web servers refuse such paths and are up to date."},
	"DRP-001": {"A request contained a command to download and run a program.", "Nothing was downloaded or run. Search your own logs for connections to the host it names, and do not open that address yourself."},
	"COR-001": {"One address tried several times to make an AI system ignore its instructions.", "Read the linked events together to see what changed from one attempt to the next."},
	"COR-002": {"One address tried several kinds of decoys.", "Check whether it is a scanner that you or a provider run. If not, search your own logs for the same address."},
	"COR-003": {"One address asked several times for tools with more power.", "Read the linked events and compare the tool names with those you really offer."},
	"COR-004": {"One address went through many decoy paths.", "Check whether it is a scanner that you or a provider run. If not, search your own logs for the same paths."},
	"COR-005": {"The requests of one address came at a pace typical of a program.", "Use it to understand the visit, not to say who it was. Monitoring tools have the same pace."},
	"COR-006": {"One address looked for several kinds of AI services.", "If you run any of them, make sure they need a sign-in and are not open to the Internet."},
	"COR-007": {"One address tried several different credentials.", "Search your own sign-in logs for failed attempts from this address. AegisMesh does not keep the credentials that were tried."},
	"COR-008": {"The same planted credential was used in several places.", "Look up where it was planted and follow its use in the linked events. Someone kept it and tried it elsewhere, so search your own sign-in logs too."},
}

func enrich(e *Entry) {
	e.Description = prose[e.ID][0]
	e.Guidance = prose[e.ID][1]
	e.ObserveOnly = e.Family == FamilyCorrelation || detect.ObserveOnly(detect.RuleID(e.ID))
}
