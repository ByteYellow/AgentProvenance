package correlation

import (
	"slices"
	"time"
)

const (
	MechanismSubprocess = "subprocess"
	MechanismInProcess  = "in_process"
	MechanismResident   = "resident_executor"

	InvocationDirect = "direct"
	InvocationIPC    = "ipc"
	InvocationRPC    = "rpc"
	InvocationMCP    = "mcp"

	LocationLocal  = "local"
	LocationRemote = "remote"
)

// ResidentRequest describes one tool-call request dispatched onto a long-lived
// resident executor (e.g. Jupyter kernel, browser context, persistent shell,
// or shared worker pool).
type ResidentRequest struct {
	ToolCallID  string
	RequestID   string
	ExecutorID  string
	Start       time.Time
	End         time.Time
	HandoffRef  string
	EvidenceRef string
	Origin      Origin
	Invocation  string
	Location    string
	Rule        string
}

// ResidentOperation describes one observed runtime operation emitted by a
// resident executor process.
type ResidentOperation struct {
	EventID    string
	ExecutorID string
	At         time.Time
	HandoffRef string
}

// ResidentDecision is the fail-closed attribution outcome for a single
// operation on a resident executor.
type ResidentDecision struct {
	ToolCallID  string
	RequestID   string
	Candidates  []string
	Attribution Attribution
}

// ResolveResidentOperation resolves a runtime operation on a shared resident
// executor using explicit request handoff when available, or non-overlapping
// request windows otherwise. Concurrent requests without request-level handoff
// always abstain as Ambiguous with SharedWorker and MissingIdentity diagnostics.
func ResolveResidentOperation(op ResidentOperation, requests []ResidentRequest) ResidentDecision {
	event := "event/" + op.EventID
	if op.EventID == "" || op.ExecutorID == "" {
		return ResidentDecision{
			Attribution: Compose(Hop{
				From:    "executor/" + op.ExecutorID,
				To:      event,
				Grade:   Unknown,
				Origin:  Derived,
				Rule:    ResidentExecutorMethod,
				Refs:    nonEmptyRefs(op.EventID),
				Reasons: []Diagnostic{MissingIdentity},
			}),
		}
	}

	// Explicit handoff path: never silently fall back to time-window guessing
	// if an explicit handoff token disagrees with recorded requests.
	if op.HandoffRef != "" {
		var matched []ResidentRequest
		for _, req := range requests {
			if req.ExecutorID != op.ExecutorID || req.ToolCallID == "" || req.HandoffRef != op.HandoffRef {
				continue
			}
			if req.Start.IsZero() || req.End.IsZero() || op.At.IsZero() || op.At.Before(req.Start) || op.At.After(req.End) {
				continue
			}
			matched = append(matched, req)
		}
		// A transcript token can rule out a candidate, but cannot identify
		// which of several active calls owns a kernel operation.
		if len(matched) == 1 {
			window := op
			window.HandoffRef = ""
			return ResolveResidentOperation(window, requests)
		}
		reasons := []Diagnostic{LifecycleConflict}
		var cands []string
		if len(matched) == 0 {
			reasons = append(reasons, MissingDispatch)
		} else {
			reasons = append(reasons, MultipleCandidates, SharedWorker)
			cands = uniqueSortedCalls(matched)
		}
		return ResidentDecision{
			Candidates: cands,
			Attribution: Compose(Hop{
				Coordinates: Coordinates{Mechanism: MechanismResident},
				From:        "executor/" + op.ExecutorID,
				To:          event,
				Grade:       Conflict,
				Origin:      Derived,
				Rule:        ResidentExecutorMethod,
				Refs:        nonEmptyRefs(op.EventID, op.HandoffRef),
				Reasons:     reasons,
			}),
		}
	}

	// Window-only path: require exact executor match and bracketing [Start, End].
	var active []ResidentRequest
	for _, req := range requests {
		if req.ExecutorID != op.ExecutorID || req.ToolCallID == "" {
			continue
		}
		if req.Start.IsZero() || req.End.IsZero() || op.At.IsZero() {
			continue
		}
		if op.At.Before(req.Start) || op.At.After(req.End) {
			continue
		}
		active = append(active, req)
	}
	switch len(active) {
	case 0:
		return ResidentDecision{
			Attribution: Compose(Hop{
				Coordinates: Coordinates{Mechanism: MechanismResident},
				From:        "executor/" + op.ExecutorID,
				To:          event,
				Grade:       Unknown,
				Origin:      Derived,
				Rule:        ResidentExecutorMethod,
				Refs:        nonEmptyRefs(op.EventID),
				Reasons:     []Diagnostic{MissingIdentity},
			}),
		}
	case 1:
		return buildResidentAttribution(op, active[0])
	default:
		cands := uniqueSortedCalls(active)
		// Multiple distinct tool calls active on the same resident executor
		// without request-level handoff cannot be disambiguated.
		if len(cands) == 1 {
			// Same tool call with multiple overlapping request records stays
			// ambiguous at request granularity if distinct request IDs exist.
			reqIDs := map[string]bool{}
			for _, r := range active {
				reqIDs[r.RequestID] = true
			}
			if len(reqIDs) == 1 {
				return buildResidentAttribution(op, active[0])
			}
		}
		return ResidentDecision{
			Candidates: cands,
			Attribution: Compose(Hop{
				Coordinates: Coordinates{Mechanism: MechanismResident},
				From:        "executor/" + op.ExecutorID,
				To:          event,
				Grade:       Ambiguous,
				Origin:      Derived,
				Rule:        ResidentExecutorMethod,
				Refs:        nonEmptyRefs(op.EventID),
				Reasons:     []Diagnostic{MultipleCandidates, SharedWorker, MissingIdentity},
			}),
		}
	}
}

func buildResidentAttribution(op ResidentOperation, req ResidentRequest) ResidentDecision {
	rule := req.Rule
	if rule == "" {
		rule = ResidentExecutorMethod
	}
	invocation := req.Invocation
	if invocation == "" {
		invocation = InvocationIPC
	}
	location := req.Location
	if location == "" {
		location = LocationLocal
	}
	dispatchRefs := nonEmptyRefs(req.RequestID, req.HandoffRef)
	if len(dispatchRefs) == 0 {
		dispatchRefs = []string{req.ToolCallID}
	}
	execNode := "executor/" + op.ExecutorID
	hop1 := Hop{
		Coordinates: Coordinates{
			Mechanism:  MechanismResident,
			Invocation: invocation,
			Location:   location,
		},
		From:         "tool/" + req.ToolCallID,
		To:           execNode,
		Grade:        Inferred,
		Origin:       Harness,
		Rule:         rule,
		Verification: "not_checked",
		Refs:         dispatchRefs,
	}
	hop2 := Hop{
		Coordinates: Coordinates{
			Mechanism: MechanismResident,
			Location:  location,
		},
		From:         execNode,
		To:           "event/" + op.EventID,
		Grade:        Inferred,
		Origin:       Derived,
		Rule:         rule,
		Verification: "not_checked",
		Refs:         nonEmptyRefs(op.EventID, op.HandoffRef),
	}
	return ResidentDecision{
		ToolCallID:  req.ToolCallID,
		RequestID:   req.RequestID,
		Attribution: Compose(hop1, hop2),
	}
}

// ExplainInProcessFile composes an attribution chain for a verified non-competing
// in-process built-in file operation (T2-L1).
func ExplainInProcessFile(callID, processInstance, eventID, declarationRef string) Attribution {
	procNode := "process/" + processInstance
	hop1 := Hop{
		Coordinates: Coordinates{
			Mechanism:  MechanismInProcess,
			Invocation: InvocationDirect,
			Location:   LocationLocal,
		},
		From:         "tool/" + callID,
		To:           procNode,
		Grade:        Inferred,
		Origin:       Harness,
		Rule:         ClaudeInProcessMethod,
		Verification: "not_checked",
		Refs:         nonEmptyRefs(declarationRef, callID),
	}
	hop2 := Hop{
		Coordinates: Coordinates{
			Mechanism: MechanismInProcess,
			Location:  LocationLocal,
		},
		From:         procNode,
		To:           "event/" + eventID,
		Grade:        Verified,
		Origin:       Independent,
		Rule:         ClaudeInProcessMethod,
		Verification: "checked",
		Refs:         nonEmptyRefs(eventID),
	}
	return Compose(hop1, hop2)
}

func uniqueSortedCalls(reqs []ResidentRequest) []string {
	var out []string
	for _, r := range reqs {
		if r.ToolCallID != "" && !slices.Contains(out, r.ToolCallID) {
			out = append(out, r.ToolCallID)
		}
	}
	slices.Sort(out)
	return out
}

func nonEmptyRefs(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
