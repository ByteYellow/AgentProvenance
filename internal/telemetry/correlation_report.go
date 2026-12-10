package telemetry

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

type CorrelationReportOptions struct {
	RunID               string
	EventID             string
	SkipIntegrity       bool
	RegisteredExecutors func([]EventRecord, map[string]*NativeLaunchEvidence) ([]ExecutorRegistrationStatus, error) `json:"-"`
}

type ExecutorRegistrationStatus struct {
	Reasons []correlation.Diagnostic `json:"reasons,omitempty"`
	Run     string                   `json:"run_id"`
	Ref     string                   `json:"registration_ref"`
	Status  string                   `json:"status"`
	Issues  []string                 `json:"issues,omitempty"`
}

type CorrelationReport struct {
	SchemaVersion         string                       `json:"schema_version"`
	RunID                 string                       `json:"run_id,omitempty"`
	EventID               string                       `json:"event_id,omitempty"`
	ResultSetID           string                       `json:"result_set_id"`
	PageHash              string                       `json:"page_hash"`
	Count                 int                          `json:"count"`
	Items                 []CorrelationEvidence        `json:"correlations"`
	ExecutorRegistrations []ExecutorRegistrationStatus `json:"executor_registrations,omitempty"`
}

type CorrelationEvidence struct {
	WorkerObservation *WorkerObservation      `json:"worker_observation,omitempty"`
	Attribution       correlation.Attribution `json:"attribution"`
	Event             CorrelationEvent        `json:"event"`
	RawIdentity       CorrelationIdentity     `json:"raw_identity"`
	ResolvedContext   CorrelationContext      `json:"resolved_context"`
	Binding           *CorrelationBinding     `json:"binding,omitempty"`
	Match             CorrelationMatch        `json:"match"`
	NativeLaunch      *NativeLaunchEvidence   `json:"native_launch,omitempty"`
	Drilldowns        []string                `json:"drilldowns,omitempty"`
}

type CorrelationEvent struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Source     string `json:"source"`
	RawEventID string `json:"raw_event_id,omitempty"`
	CreatedAt  string `json:"created_at"`
}

type CorrelationIdentity struct {
	RunID       string   `json:"run_id,omitempty"`
	ProcessID   string   `json:"process_id,omitempty"`
	ContainerID string   `json:"container_id,omitempty"`
	CgroupID    string   `json:"cgroup_id,omitempty"`
	PID         int64    `json:"pid,omitempty"`
	TGID        int64    `json:"tgid,omitempty"`
	PPID        int64    `json:"ppid,omitempty"`
	Keys        []string `json:"keys,omitempty"`
}

type CorrelationContext struct {
	RunID      string `json:"run_id,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	AttemptID  string `json:"attempt_id,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	ProcessID  string `json:"process_id,omitempty"`
	SnapshotID string `json:"snapshot_id,omitempty"`
}

type CorrelationBinding struct {
	ID            string   `json:"id"`
	RunID         string   `json:"run_id,omitempty"`
	SessionID     string   `json:"session_id,omitempty"`
	AttemptID     string   `json:"attempt_id,omitempty"`
	ToolCallID    string   `json:"tool_call_id,omitempty"`
	ProcessID     string   `json:"process_id,omitempty"`
	ContainerID   string   `json:"container_id,omitempty"`
	CgroupID      string   `json:"cgroup_id,omitempty"`
	RootPID       int64    `json:"root_pid,omitempty"`
	PID           int64    `json:"pid,omitempty"`
	StartedAt     string   `json:"started_at,omitempty"`
	EndedAt       string   `json:"ended_at,omitempty"`
	BindingSource string   `json:"binding_source,omitempty"`
	Confidence    float64  `json:"confidence"`
	IdentityKeys  []string `json:"identity_keys,omitempty"`
}

type CorrelationMatch struct {
	Reconstructed       bool     `json:"reconstructed,omitempty"`
	Status              string   `json:"status"`
	Method              string   `json:"method"`
	Confidence          float64  `json:"confidence"`
	BindingID           string   `json:"binding_id,omitempty"`
	MatchedKeys         []string `json:"matched_keys,omitempty"`
	Reason              string   `json:"reason"`
	TimeWindow          string   `json:"time_window,omitempty"`
	ScopeOnly           bool     `json:"scope_only,omitempty"`
	Ambiguous           bool     `json:"ambiguous,omitempty"`
	CandidateBindingIDs []string `json:"candidate_binding_ids,omitempty"`
	CandidateCount      int      `json:"candidate_count,omitempty"`
}

func BuildCorrelationReport(db *sql.DB, opts CorrelationReportOptions) (CorrelationReport, error) {
	events, err := correlationReportEvents(db, opts)
	if err != nil {
		return CorrelationReport{}, err
	}
	items := make([]CorrelationEvidence, 0, len(events))
	launches, err := nativeLaunchReadback(db, events)
	if err != nil {
		return CorrelationReport{}, err
	}
	mechanisms, err := derivedMechanismReadback(db, events)
	if err != nil {
		return CorrelationReport{}, err
	}
	var registrations []ExecutorRegistrationStatus
	if opts.RegisteredExecutors != nil {
		registrations, err = opts.RegisteredExecutors(events, launches)
		if err != nil {
			return CorrelationReport{}, err
		}
	}
	for i := range registrations {
		registrations[i].Reasons = registrationReasons(registrations[i].Issues)
	}
	preBindings, preAttemptEdges, err := preloadCorrelationLookups(db, events)
	if err != nil {
		return CorrelationReport{}, err
	}
	for _, event := range events {
		item, err := buildCorrelationEvidenceCached(db, event, preBindings, preAttemptEdges)
		if err != nil {
			return CorrelationReport{}, err
		}
		item.NativeLaunch = launches[event.ID]
		if correlation.IsResidentFile(event.ID, event.EventType) && mechanisms[event.ID] != nil {
			item.Attribution = *mechanisms[event.ID]
			items = append(items, item)
			continue
		}
		if chain := mechanisms[event.ID]; chain != nil && (item.NativeLaunch == nil || correlation.IsUVEffect(event.EventType)) {
			item.Attribution = *chain
		} else {
			item.Attribution = explainAttribution(event, item.Match, item.Binding, item.NativeLaunch)
		}
		if correlation.IsUVEffect(event.EventType) {
			applyUVReadback(&item, event)
		} else if item.Match.Status == "unresolved" && len(item.Attribution.Hops) > 0 && strings.HasPrefix(item.Attribution.Hops[0].From, "tool/") {
			switch item.Attribution.Grade {
			case correlation.Verified, correlation.Bound, correlation.Inferred:
				item.ResolvedContext.ToolCallID = strings.TrimPrefix(item.Attribution.Hops[0].From, "tool/")
				item.Match.Status = "resolved"
				if item.Match.Method == "" && item.Attribution.Hops[0].Rule != "" {
					item.Match.Method = item.Attribution.Hops[0].Rule
				}
				item.Match.Reason = "attributed via " + string(item.Attribution.Grade) + " execution chain"
			}
		}
		items = append(items, item)
	}
	report := CorrelationReport{
		SchemaVersion:         "agentprovenance.telemetry_correlations/v1",
		RunID:                 opts.RunID,
		EventID:               opts.EventID,
		Count:                 len(items),
		Items:                 items,
		ExecutorRegistrations: registrations,
	}
	if !opts.SkipIntegrity {
		resultSetID, pageHash, err := correlationReportIntegrity(report)
		if err == nil {
			report.ResultSetID = resultSetID
			report.PageHash = pageHash
		}
	}
	return report, nil
}

type attemptEdgeRow struct {
	fromID        string
	sourceEventID string
}

type attemptEdgeKey struct {
	runID string
	toID  string
}

func preloadCorrelationLookups(db *sql.DB, events []EventRecord) (map[string]correlation.Binding, map[attemptEdgeKey][]attemptEdgeRow, error) {
	if db == nil || len(events) == 0 {
		return nil, nil, nil
	}
	bindingIDs := make([]string, 0)
	seenBinding := make(map[string]struct{})
	attemptTargetsByRun := make(map[string][]string)
	seenAttempt := make(map[attemptEdgeKey]struct{})
	for _, event := range events {
		if recorded, hasRecorded := recordedCorrelation(event.Payload); hasRecorded && recorded.BindingID != "" {
			if _, ok := seenBinding[recorded.BindingID]; !ok {
				seenBinding[recorded.BindingID] = struct{}{}
				bindingIDs = append(bindingIDs, recorded.BindingID)
			}
		}
		if event.RunID != "" && strings.Contains(event.Payload, `"attempt_id"`) {
			k := attemptEdgeKey{runID: event.RunID, toID: "runtime_event/" + event.ID}
			if _, ok := seenAttempt[k]; !ok {
				seenAttempt[k] = struct{}{}
				attemptTargetsByRun[event.RunID] = append(attemptTargetsByRun[event.RunID], k.toID)
			}
		}
	}

	bindings := make(map[string]correlation.Binding, len(bindingIDs))
	for chunk := range slices.Chunk(bindingIDs, 512) {
		raw, err := json.Marshal(chunk)
		if err != nil {
			return nil, nil, err
		}
		rows, err := db.Query(`SELECT id, run_id, session_id, attempt_id, tool_call_id, process_id, container_id, cgroup_id, root_pid, pid, started_at, ended_at, binding_source, confidence
			FROM execution_context_bindings WHERE id IN (SELECT value FROM json_each(?))`, string(raw))
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var b correlation.Binding
			if err := rows.Scan(&b.ID, &b.RunID, &b.SessionID, &b.AttemptID, &b.ToolCallID, &b.ProcessID, &b.ContainerID, &b.CgroupID, &b.RootPID, &b.PID, &b.StartedAt, &b.EndedAt, &b.BindingSource, &b.Confidence); err != nil {
				rows.Close()
				return nil, nil, err
			}
			b.ConfidenceSet = true
			bindings[b.ID] = b
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, nil, err
		}
	}

	attemptEdges := make(map[attemptEdgeKey][]attemptEdgeRow, len(seenAttempt))
	for runID, toIDs := range attemptTargetsByRun {
		for chunk := range slices.Chunk(toIDs, 512) {
			raw, err := json.Marshal(chunk)
			if err != nil {
				return nil, nil, err
			}
			for _, toID := range chunk {
				// Record queried keys as present (empty slice means 0 edges in DB).
				k := attemptEdgeKey{runID: runID, toID: toID}
				if _, ok := attemptEdges[k]; !ok {
					attemptEdges[k] = nil
				}
			}
			rows, err := db.Query(`SELECT to_id, from_id, COALESCE(source_event_id,'') FROM graph_edges
				WHERE run_id=? AND edge_type='runtime_attempt_event' AND to_id IN (SELECT value FROM json_each(?))`, runID, string(raw))
			if err != nil {
				return nil, nil, err
			}
			for rows.Next() {
				var toID, fromID, sourceEventID string
				if err := rows.Scan(&toID, &fromID, &sourceEventID); err != nil {
					rows.Close()
					return nil, nil, err
				}
				k := attemptEdgeKey{runID: runID, toID: toID}
				attemptEdges[k] = append(attemptEdges[k], attemptEdgeRow{fromID: fromID, sourceEventID: sourceEventID})
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return bindings, attemptEdges, nil
}

func correlationReportEvents(db *sql.DB, opts CorrelationReportOptions) ([]EventRecord, error) {
	filter := Filter{RunID: opts.RunID}
	if opts.EventID == "" {
		return ListEventsFiltered(db, filter)
	}
	var event EventRecord
	err := db.QueryRow(`SELECT id, COALESCE(run_id, ''), COALESCE(session_id, ''), COALESCE(tool_call_id, ''),
		COALESCE(process_id, ''), COALESCE(snapshot_id, ''), COALESCE(raw_event_id, ''),
		COALESCE(correlation_method, ''), COALESCE(correlation_confidence, 0),
		COALESCE(container_id, ''), COALESCE(cgroup_id, ''), COALESCE(pid, 0),
		COALESCE(tgid, 0), COALESCE(ppid, 0), COALESCE(binding_source, ''),
		source, event_type, payload, created_at
		FROM events WHERE id = ?`, opts.EventID).Scan(&event.ID, &event.RunID, &event.SessionID, &event.ToolCallID,
		&event.ProcessID, &event.SnapshotID, &event.RawEventID, &event.CorrelationMethod, &event.CorrelationConfidence,
		&event.ContainerID, &event.CgroupID, &event.PID, &event.TGID, &event.PPID, &event.BindingSource, &event.Source, &event.EventType,
		&event.Payload, &event.CreatedAt)
	if err != nil {
		return nil, err
	}
	if opts.RunID != "" && event.RunID != opts.RunID {
		return nil, fmt.Errorf("event %s is not in run %s", opts.EventID, opts.RunID)
	}
	return []EventRecord{event}, nil
}

func buildCorrelationEvidence(db *sql.DB, event EventRecord) (CorrelationEvidence, error) {
	return buildCorrelationEvidenceCached(db, event, nil, nil)
}

func buildCorrelationEvidenceCached(db *sql.DB, event EventRecord, preBindings map[string]correlation.Binding, preAttemptEdges map[attemptEdgeKey][]attemptEdgeRow) (CorrelationEvidence, error) {
	recorded, hasRecorded := recordedCorrelation(event.Payload)
	bindingID := recorded.BindingID
	if !hasRecorded && correlationStatus(event) == "resolved" {
		match, ok, err := correlation.Resolve(db, correlation.RawIdentity{
			RunID:       event.RunID,
			ProcessID:   event.ProcessID,
			ContainerID: event.ContainerID,
			CgroupID:    event.CgroupID,
			PID:         event.PID,
			TGID:        event.TGID,
			PPID:        event.PPID,
			Timestamp:   event.CreatedAt,
		})
		if err != nil {
			return CorrelationEvidence{}, err
		}
		if ok {
			bindingID = match.ID
		}
	}
	var binding *CorrelationBinding
	if bindingID != "" {
		var found correlation.Binding
		var ok bool
		if preBindings != nil {
			found, ok = preBindings[bindingID]
		}
		if !ok {
			var err error
			found, ok, err = correlation.GetBinding(db, bindingID)
			if err != nil {
				return CorrelationEvidence{}, err
			}
		}
		// Keep the recorded ID, but never follow a stale or imported pointer
		// across the boundary of the event's Run.
		if ok && event.RunID != "" && found.RunID == event.RunID {
			view := bindingView(found)
			binding = &view
		}
	}
	match := CorrelationMatch{
		Reconstructed:       bindingID != "" && (!hasRecorded || recorded.Method != event.CorrelationMethod),
		Status:              correlationStatus(event),
		Method:              event.CorrelationMethod,
		Confidence:          event.CorrelationConfidence,
		BindingID:           bindingID,
		MatchedKeys:         matchedCorrelationKeys(event.CorrelationMethod),
		Reason:              correlationReason(event),
		ScopeOnly:           recorded.ScopeOnly,
		Ambiguous:           recorded.Ambiguous,
		CandidateBindingIDs: recorded.CandidateBindingIDs,
		CandidateCount:      recorded.CandidateCount,
	}
	attemptID := ""
	if match.Status == "resolved" || match.Status == "provided" {
		var err error
		attemptID, err = recordedEventAttemptCached(db, event, preAttemptEdges)
		if err != nil {
			return CorrelationEvidence{}, err
		}
	}
	if binding != nil {
		match.TimeWindow = binding.StartedAt + ".." + binding.EndedAt
	}
	return CorrelationEvidence{
		Event: CorrelationEvent{
			ID: event.ID, Type: event.EventType, Source: event.Source, RawEventID: event.RawEventID, CreatedAt: event.CreatedAt,
		},
		RawIdentity: CorrelationIdentity{
			RunID: event.RunID, ProcessID: event.ProcessID, ContainerID: event.ContainerID, CgroupID: event.CgroupID,
			PID: event.PID, TGID: event.TGID, PPID: event.PPID, Keys: eventIdentityKeys(event),
		},
		ResolvedContext: CorrelationContext{
			RunID: event.RunID, SessionID: event.SessionID, AttemptID: attemptID, ToolCallID: event.ToolCallID, ProcessID: event.ProcessID, SnapshotID: event.SnapshotID,
		},
		Binding:    binding,
		Match:      match,
		Drilldowns: correlationDrilldowns(event),
	}, nil
}

// Report the decision persisted for this event, not the current attempt of a
// mutable tool call or binding. A partial import may retain only one half.
func recordedEventAttempt(db *sql.DB, event EventRecord) (string, error) {
	return recordedEventAttemptCached(db, event, nil)
}

func recordedEventAttemptCached(db *sql.DB, event EventRecord, preAttemptEdges map[attemptEdgeKey][]attemptEdgeRow) (string, error) {
	if event.RunID == "" || !strings.Contains(event.Payload, `"attempt_id"`) {
		return "", nil
	}
	var envelope struct {
		AttemptID string          `json:"attempt_id"`
		RolloutID *string         `json:"rollout_id"`
		Payload   json.RawMessage `json:"payload"`
	}
	if json.Unmarshal([]byte(event.Payload), &envelope) != nil || envelope.AttemptID == "" || envelope.RolloutID == nil || len(envelope.Payload) == 0 {
		return "", nil
	}
	if preAttemptEdges != nil {
		if rows, ok := preAttemptEdges[attemptEdgeKey{runID: event.RunID, toID: "runtime_event/" + event.ID}]; ok {
			if len(rows) == 0 {
				return "", nil
			}
			for _, r := range rows {
				if r.fromID != envelope.AttemptID || r.sourceEventID != event.ID {
					return "", nil
				}
			}
			return envelope.AttemptID, nil
		}
	}
	var backed bool
	err := db.QueryRow(`SELECT COALESCE(min(from_id = ? AND source_event_id = ?),0) FROM graph_edges
		WHERE run_id=? AND to_id=? AND edge_type='runtime_attempt_event'`, envelope.AttemptID, event.ID, event.RunID, "runtime_event/"+event.ID).Scan(&backed)
	if err != nil || !backed {
		return "", err
	}
	return envelope.AttemptID, nil
}

func bindingView(binding correlation.Binding) CorrelationBinding {
	record := EventRecord{ProcessID: binding.ProcessID, ContainerID: binding.ContainerID, CgroupID: binding.CgroupID, PID: binding.PID}
	return CorrelationBinding{
		ID: binding.ID, RunID: binding.RunID, SessionID: binding.SessionID, AttemptID: binding.AttemptID,
		ToolCallID: binding.ToolCallID, ProcessID: binding.ProcessID, ContainerID: binding.ContainerID,
		CgroupID: binding.CgroupID, RootPID: binding.RootPID, PID: binding.PID, StartedAt: binding.StartedAt,
		EndedAt: binding.EndedAt, BindingSource: binding.BindingSource, Confidence: binding.Confidence,
		IdentityKeys: eventIdentityKeys(record),
	}
}

func recordedCorrelation(payload string) (CorrelationMatch, bool) {
	// Attempt/rollout metadata wraps the original correlation envelope.
	for depth := 0; depth < 8; depth++ {
		var decoded struct {
			Correlation *CorrelationMatch `json:"correlation"`
			Payload     json.RawMessage   `json:"payload"`
		}
		if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
			break
		}
		if decoded.Correlation != nil {
			return *decoded.Correlation, true
		}
		if len(decoded.Payload) == 0 {
			break
		}
		payload = string(decoded.Payload)
	}
	return CorrelationMatch{}, false
}

func correlationStatus(event EventRecord) string {
	match, _ := recordedCorrelation(event.Payload)
	return matchStatus(event, match)
}

func matchStatus(event EventRecord, match CorrelationMatch) string {
	if match.Ambiguous {
		return "ambiguous"
	}
	if match.ScopeOnly {
		return "scope_only"
	}
	if event.CorrelationMethod == "" || event.CorrelationMethod == "unresolved" || event.CorrelationConfidence == 0 {
		return "unresolved"
	}
	if event.CorrelationMethod == "provided_context" {
		return "provided"
	}
	return "resolved"
}

func matchedCorrelationKeys(method string) []string {
	if method == "" {
		return nil
	}
	parts := strings.Split(method, ":")
	if len(parts) != 2 {
		return []string{method}
	}
	keys := strings.Split(parts[1], "+")
	sort.Strings(keys)
	return keys
}

func correlationReason(event EventRecord) string {
	if event.CorrelationMethod == "sampling_trigger_scope:cgroup_id+time" {
		return "the kernel sampling trigger identifies this Run; procfs task identity was unavailable"
	}
	switch correlationStatus(event) {
	case "ambiguous":
		return "overlapping bindings disagree; only their common execution scope is retained"
	case "scope_only":
		return "runtime identity matched an execution scope; no tool-call or application-process attribution was selected"
	case "resolved":
		return "runtime identity matched ToolCallScope binding"
	case "provided":
		return "application context was provided with the telemetry event"
	default:
		return "no ToolCallScope binding matched the raw runtime identity"
	}
}

func correlationDrilldowns(event EventRecord) []string {
	out := []string{"graph explain --event " + event.ID}
	if event.RunID != "" {
		out = append(out, "observe event --run "+event.RunID+" --event "+event.ID)
	}
	if event.ProcessID != "" && event.RunID != "" {
		out = append(out, "observe process --run "+event.RunID+" --process "+event.ProcessID)
	}
	if event.ToolCallID != "" && event.RunID != "" {
		out = append(out, "timeline --run "+event.RunID+" --tool-call "+event.ToolCallID+" --view causality")
	}
	return out
}

func correlationReportIntegrity(report CorrelationReport) (string, string, error) {
	data := map[string]any{
		"kind":     "telemetry_correlations_result_set",
		"run_id":   report.RunID,
		"event_id": report.EventID,
		"items":    report.Items,
	}
	if len(report.ExecutorRegistrations) > 0 {
		data["executor_registrations"] = report.ExecutorRegistrations
	}
	resultSetID, err := digestCorrelation(data)
	if err != nil {
		return "", "", err
	}
	pageHash, err := digestCorrelation(map[string]any{
		"kind":          "telemetry_correlations_page",
		"result_set_id": resultSetID,
		"items":         report.Items,
	})
	if err != nil {
		return "", "", err
	}
	return resultSetID, pageHash, nil
}

func digestCorrelation(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
