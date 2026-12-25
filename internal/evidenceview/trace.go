package evidenceview

// AnalysisVersion numbers the rules behind readings and step shapes. A stored
// reading or step digest names the version that made it, so raise it whenever
// the same events can produce another reading or another campaign id.
// TestAnalysisVersionPinsResults fails when the results change without it.
const AnalysisVersion = 1

// Trace is what may be kept of a visit after its events are gone: catalog and
// closed-vocabulary values and a digest of its first steps, no observed text.
type Trace struct {
	// CampaignID is the id a campaign of visits starting this way has, or ""
	// for visits too short to compare. One visit alone is not a campaign.
	CampaignID string
	// Steps is how many leading steps the id covers.
	Steps int
	// Stages lists the static stages of the visit's steps, in stage order.
	Stages []string
	// Reading is the actor assessment code.
	Reading string
}

// Trace derives the lasting part of a visit under the rules of AnalysisVersion.
func (s *Session) Trace(tenant string) Trace {
	t := Trace{Reading: s.Actor.Assessment, Stages: []string{}}
	if len(s.steps) < MinCampaignSteps {
		return t
	}
	present := map[string]bool{}
	for _, step := range s.steps {
		present[step.stage] = true
	}
	t.CampaignID = CampaignID(tenant, fingerprint(s.steps))
	t.Steps = min(len(s.steps), CampaignPrefixSteps)
	t.Stages = orderedStages(present)
	return t
}

// Stages returns the closed stage vocabulary in order.
func Stages() []string { return append([]string{}, stageOrder...) }

// Readings returns the closed assessment vocabulary.
func Readings() []string {
	return []string{AssessmentInconclusive, AssessmentAutomated, AssessmentAgent, AssessmentHuman}
}
