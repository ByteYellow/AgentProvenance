package correlation

import "slices"

const AttributionRule = "agentprov.execution_attribution/v1"

type Grade string
type Origin string
type Diagnostic string

const (
	Verified  Grade = "verified"
	Bound     Grade = "bound"
	Inferred  Grade = "inferred"
	Ambiguous Grade = "ambiguous"
	Unknown   Grade = "unknown"
	Conflict  Grade = "conflict"

	Independent Origin = "independently_witnessed"
	Executor    Origin = "executor_attested"
	Harness     Origin = "harness_reported"
	Provider    Origin = "provider_attested"
	Agent       Origin = "agent_asserted"
	Derived     Origin = "derived"

	MissingIdentity    Diagnostic = "missing_execution_identity"
	SharedWorker       Diagnostic = "shared_worker"
	MissingDispatch    Diagnostic = "missing_dispatch_receipt"
	MultipleCandidates Diagnostic = "ambiguous_candidates"
	LifecycleConflict  Diagnostic = "lifecycle_conflict"
	ClockUncertainty   Diagnostic = "clock_uncertainty"
	BudgetExhausted    Diagnostic = "capture_budget_exhausted"
	Degraded           Diagnostic = "telemetry_degraded"
)

// Coordinates describe an observed hop. Omit axes that have no witness;
// e.g. an exec event alone says nothing about local vs remote dispatch.
type Coordinates struct {
	Mechanism  string `json:"mechanism,omitempty"`
	Invocation string `json:"invocation,omitempty"`
	Location   string `json:"location,omitempty"`
}

type Hop struct {
	Coordinates
	From         string       `json:"from"`
	To           string       `json:"to"`
	Grade        Grade        `json:"grade"`
	Origin       Origin       `json:"origin"`
	Rule         string       `json:"rule_version"`
	Verification string       `json:"verification"`
	Refs         []string     `json:"evidence_refs,omitempty"`
	Reasons      []Diagnostic `json:"reasons,omitempty"`
}

type AttributionSummary struct {
	Rule      string       `json:"rule_version"`
	Grade     Grade        `json:"grade"`
	Mechanism string       `json:"mechanism,omitempty"`
	Reasons   []Diagnostic `json:"reasons,omitempty"`
}

type Attribution struct {
	AttributionSummary
	Hops []Hop `json:"hops"`
}

// Compose consumes internal witnesses, never a caller-supplied probability or
// the signature on a transport bundle. Preserve each hop even on disagreement.
func Compose(hops ...Hop) Attribution {
	a := Attribution{AttributionSummary: AttributionSummary{Rule: AttributionRule, Grade: Verified}, Hops: slices.Clone(hops)}
	if len(hops) == 0 {
		a.Grade, a.Reasons = Unknown, []Diagnostic{MissingIdentity}
	}
	for i := range a.Hops {
		h := &a.Hops[i]
		h.Reasons = slices.Clone(h.Reasons)
		if h.Verification == "" {
			h.Verification = "not_checked"
		}
		if h.Verification == "failed" {
			h.Grade = Conflict
		}
		if h.From == "" || h.To == "" || h.Rule == "" || len(h.Refs) == 0 || slices.Contains(h.Refs, "") {
			h.Grade = weaker(h.Grade, Unknown)
			if len(h.Reasons) == 0 {
				h.Reasons = append(h.Reasons, MissingIdentity)
			}
		}
		if i > 0 && a.Hops[i-1].To != h.From {
			h.Grade = Conflict
			h.Reasons = append(h.Reasons, LifecycleConflict)
		}
		switch h.Origin {
		case Independent:
			if h.Verification != "checked" {
				h.Grade = weaker(h.Grade, Inferred)
			}
		case Executor:
			if h.Verification == "checked" {
				h.Grade = weaker(h.Grade, Bound)
			} else {
				h.Grade = weaker(h.Grade, Inferred)
			}
		case Provider, Harness, Agent, Derived:
			h.Grade = weaker(h.Grade, Inferred)
		default:
			h.Grade = weaker(h.Grade, Unknown)
		}
		h.Grade = weaker(Verified, h.Grade)
		a.Grade = weaker(a.Grade, h.Grade)
		if a.Mechanism == "" && h.Mechanism != "" {
			a.Mechanism = h.Mechanism
		}
		for _, reason := range h.Reasons {
			if !slices.Contains(a.Reasons, reason) {
				a.Reasons = append(a.Reasons, reason)
			}
		}
	}
	return a
}

func weaker(left, right Grade) Grade {
	// Unknown takes precedence over ambiguity only for the headline;
	// both diagnostics remain available to readers.
	switch right {
	case Conflict, Unknown, Ambiguous, Inferred, Bound, Verified:
	default:
		right = Unknown
	}
	for _, g := range [...]Grade{Conflict, Unknown, Ambiguous, Inferred, Bound, Verified} {
		if g == left || g == right {
			return g
		}
	}
	return Unknown
}
