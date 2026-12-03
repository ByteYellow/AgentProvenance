package telemetry

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

var forbiddenRawPayloadFields = map[string]bool{
	"run_id":       true,
	"rollout_id":   true,
	"attempt_id":   true,
	"session_id":   true,
	"tool_call_id": true,
	"process_id":   true,
	"snapshot_id":  true,
	"correlation":  true,
}

func ValidateRawPayload(eventType, payload string) error {
	raw, err := decodePayloadObject(payload)
	if err != nil {
		return err
	}
	return validateRawBody(eventType, raw)
}

func validateRawBody(eventType string, raw map[string]any) error {
	if field := findForbiddenRawPayloadField(raw); field != "" {
		return fmt.Errorf("raw telemetry payload must not contain application/correlation field %q", field)
	}
	return validateEventBody(eventType, raw)
}

func ValidateStoredPayload(eventType, payload string) error {
	raw, err := decodePayloadObject(payload)
	if err != nil {
		return err
	}
	body := unwrapStoredPayload(raw)
	if field := findForbiddenRawPayloadField(body); field != "" {
		return fmt.Errorf("stored telemetry raw body contains application/correlation field %q", field)
	}
	return validateEventBody(eventType, body)
}

// CorrelationClass labels the PROVENANCE of an event's correlation so a security
// consumer can distinguish a self-join from independent corroboration. It is the
// correlation-STRENGTH axis only; whether the scope launched the process is a
// separate, orthogonal fact (see SelfLaunched). The two combine in the UI: a
// sensor event matched to a self-launched binding is kernel_correlated AND
// self_launched. It is a pure function of already-stored fields:
//   - self_observed:   we only know about this event because AgentProvenance
//     itself produced the observation (record's own process-tree sampling / file
//     diff / direct record events, or the zero_sdk_process_tree method). There
//     is no independent kernel witness, so its confidence is self-consistency,
//     NOT independent evidence. Keyed on the event SOURCE, not on any synthetic
//     container-id string: a real kernel event that merely matched a
//     record-launched binding is independently witnessed and stays
//     kernel_correlated (that is what SelfLaunched is for).
//   - context_asserted: the caller provided full run/session/tool_call context;
//     no correlation was performed.
//   - kernel_correlated: independent system telemetry (Falco/Tetragon/own eBPF
//     sensor) joined to app context through a binding. This is the real claim.
//   - runtime_scoped: Sentry telemetry assigned to a registered sandbox Run,
//     without a host PID or application Tool Call join.
//   - uncorrelated:     could not be resolved.
func CorrelationClass(source, method, containerID string, confidence float64) string {
	if (source == workspaceAccountingSource || source == "agentprov_ebpf") && method == WorkspaceScopeMethod {
		return "runtime_scoped"
	}
	if source == "gvisor_seccheck" && method == "runtime_scope" {
		return "runtime_scoped"
	}
	if source == "record" || source == "record_process_sample" || source == "record_file_diff" || source == "procfs_access_control" || source == "audit_reader" ||
		method == "zero_sdk_process_tree" {
		return "self_observed"
	}
	if method == "provided_context" {
		return "context_asserted"
	}
	if strings.TrimSpace(method) == "" || method == "unresolved" || confidence == 0 {
		return "uncorrelated"
	}
	return "kernel_correlated"
}

// SelfLaunched reports whether the process behind this event was started by
// AgentProvenance itself (zero-SDK record mode / control-plane launch). It is
// orthogonal to CorrelationClass: an independently-witnessed kernel event can
// be self_launched too. It is derived from the event source (record's own
// events are self-launched by construction) and from the binding_source of the
// binding the event resolved against, so it survives onto agentprov_ebpf
// sensor events that matched a record/control-plane binding.
func SelfLaunched(source, bindingSource string) bool {
	switch source {
	case "record", "record_process_sample", "record_file_diff":
		return true
	}
	// Only bindings whose source EXPLICITLY records a launch by us count. The
	// generic "control_plane" default and daemon-API/ai_asserted binds are
	// ambiguous (they may anchor externally-observed telemetry), so they are
	// deliberately excluded rather than over-claim that we started the process.
	switch bindingSource {
	case "zero_sdk_record", "zero_sdk_record_descendant", "rollout_local", "rollout_docker", "control_exec":
		return true
	}
	return false
}

func TelemetrySource(source string, correlationMethod string) bool {
	if strings.TrimSpace(correlationMethod) != "" {
		return true
	}
	switch source {
	case "gvisor_seccheck", "filtered_telemetry", "wrapper_runtime", "tetragon_jsonl", "falco_jsonl", "loongcollector_jsonl", "agentprov_ebpf", "native_runtime", "record_file_diff", "record_process_sample", "apparmor_audit", "seccomp_audit", "procfs_access_control", "audit_reader":
		return true
	default:
		return false
	}
}

type EventExplanation struct {
	Receiver              string   `json:"receiver"`
	SourceFormat          string   `json:"source_format"`
	RawEventID            string   `json:"raw_event_id,omitempty"`
	NormalizedEventType   string   `json:"normalized_event_type"`
	SchemaStatus          string   `json:"schema_status"`
	SchemaError           string   `json:"schema_error,omitempty"`
	IdentityKeys          []string `json:"identity_keys,omitempty"`
	CorrelationMethod     string   `json:"correlation_method,omitempty"`
	CorrelationConfidence float64  `json:"correlation_confidence"`
	CorrelationClass      string   `json:"correlation_class,omitempty"`
	CorrelationStatus     string   `json:"correlation_status"`
}

func ExplainEventRecord(event EventRecord) EventExplanation {
	explanation := EventExplanation{
		Receiver:              receiverName(event.Source),
		SourceFormat:          sourceFormat(event.Source),
		RawEventID:            event.RawEventID,
		NormalizedEventType:   event.EventType,
		SchemaStatus:          "valid",
		IdentityKeys:          eventIdentityKeys(event),
		CorrelationMethod:     event.CorrelationMethod,
		CorrelationConfidence: event.CorrelationConfidence,
		CorrelationClass:      CorrelationClass(event.Source, event.CorrelationMethod, event.ContainerID, event.CorrelationConfidence),
		CorrelationStatus:     "provided",
	}
	if event.CorrelationMethod == WorkspaceScopeMethod {
		explanation.CorrelationStatus = "scope_only"
	} else if strings.TrimSpace(event.CorrelationMethod) == "unresolved" || event.CorrelationConfidence == 0 {
		explanation.CorrelationStatus = "unresolved"
	} else if strings.TrimSpace(event.CorrelationMethod) != "" && event.CorrelationMethod != "provided_context" {
		explanation.CorrelationStatus = "resolved"
	}
	if err := ValidateStoredPayload(event.EventType, event.Payload); err != nil {
		explanation.SchemaStatus = "invalid"
		explanation.SchemaError = err.Error()
	}
	return explanation
}

func receiverName(source string) string {
	switch source {
	case "tetragon_jsonl":
		return "tetragon"
	case "falco_jsonl":
		return "falco"
	case "loongcollector_jsonl":
		return "loongcollector"
	case "agentprov_ebpf", workspaceAccountingSource:
		return "agentprov_sensor"
	case "apparmor_audit", "seccomp_audit":
		return "linux_audit"
	case "wrapper_runtime", "native_runtime", "record_file_diff", "record_process_sample", "filtered_telemetry":
		return source
	default:
		if strings.TrimSpace(source) == "" {
			return "unknown"
		}
		return source
	}
}

func sourceFormat(source string) string {
	switch source {
	case "gvisor_seccheck":
		return "seccheck_protobuf"
	case "apparmor_audit", "seccomp_audit":
		return "linux_audit"
	case "tetragon_jsonl", "falco_jsonl", "loongcollector_jsonl", "agentprov_ebpf", workspaceAccountingSource, "procfs_access_control":
		return "jsonl"
	case "wrapper_runtime", "native_runtime", "record_file_diff", "record_process_sample", "filtered_telemetry", "audit_reader":
		return "normalized"
	default:
		return "unknown"
	}
}

func eventIdentityKeys(event EventRecord) []string {
	keys := []string{}
	if event.ProcessID != "" {
		keys = append(keys, "process_id")
	}
	if event.ContainerID != "" {
		keys = append(keys, "container_id")
	}
	if event.CgroupID != "" {
		keys = append(keys, "cgroup_id")
	}
	if event.PID != 0 {
		keys = append(keys, "pid")
	}
	if event.TGID != 0 {
		keys = append(keys, "tgid")
	}
	if event.PPID != 0 {
		keys = append(keys, "ppid")
	}
	sort.Strings(keys)
	return keys
}

func decodePayloadObject(payload string) (map[string]any, error) {
	if strings.TrimSpace(payload) == "" {
		payload = "{}"
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(payload), &raw); err != nil {
		return nil, fmt.Errorf("telemetry payload must be a JSON object: %w", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("telemetry payload must be a JSON object")
	}
	return raw, nil
}

func unwrapStoredPayload(raw map[string]any) map[string]any {
	current := raw
	for {
		if nested, ok := current["payload"].(map[string]any); ok {
			current = nested
			continue
		}
		if nested, ok := current["raw"].(map[string]any); ok {
			current = nested
			continue
		}
		return current
	}
}

func findForbiddenRawPayloadField(value any) string {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if forbiddenRawPayloadFields[key] {
				return key
			}
			if field := findForbiddenRawPayloadField(nested); field != "" {
				return field
			}
		}
	case []any:
		for _, item := range typed {
			if field := findForbiddenRawPayloadField(item); field != "" {
				return field
			}
		}
	}
	return ""
}

func validateEventBody(eventType string, body map[string]any) error {
	if _, scoped := body["workspace_capture"]; scoped {
		return validateWorkspaceOpen(eventType, body)
	}
	switch eventType {
	case workspaceCoverageEvent:
		return validateWorkspaceCoverage(body)
	case "runtime_collection", "runtime_observation":
		envelope, ok := body["sentry"].(map[string]any)
		if !ok || stringField(envelope, "schema_version") != SecCheckSchema || stringField(body, "operation") == "" || stringField(body, "observation_stage") == "" {
			return fmt.Errorf("%s requires a versioned runtime observation", eventType)
		}
	case "execve":
		if stringSlice(body["argv"]) == nil && stringField(body, "command") == "" {
			return fmt.Errorf("execve payload requires argv[] or command")
		}
	case "process_exit", "thread_exit":
		_, code := numberField(body, "exit_code")
		signal, signaled := numberField(body, "exit_signal")
		if !code && (!signaled || signal <= 0 || signal > 64 || signal != float64(int(signal))) {
			return fmt.Errorf("%s payload requires numeric exit_code or valid exit_signal", eventType)
		}
	case "syscall_result":
		if _, ok := numberField(body, "syscall_result"); !ok || firstString(body, "operation") == "" {
			return fmt.Errorf("syscall_result payload requires operation and numeric syscall_result")
		}
	case "access_control_state":
		return validateAccessStateBody(body)
	case "access_control_collection":
		if stringField(body, "schema_version") != AuditCollectionSchema || stringField(body, "evidence_kind") != "collection_status" || stringField(body, "reader_id") == "" || stringField(body, "source_path") == "" || stringField(body, "coverage_scope") != "selected_source_file" || stringField(body, "upstream_loss") != "unknown" {
			return fmt.Errorf("access_control_collection payload requires versioned reader identity and explicit source-only coverage")
		}
		switch stringField(body, "status") {
		case "reading", "waiting", "stopped", "failed":
		default:
			return fmt.Errorf("access_control_collection status must be reading, waiting, stopped or failed")
		}
		for _, key := range []string{"committed_offset", "pending_bytes", "read", "ingested", "duplicates", "skipped", "failed", "identity_incomplete", "batches"} {
			value, ok := numberField(body, key)
			if !ok || value < 0 || value != float64(int64(value)) {
				return fmt.Errorf("access_control_collection %s must be a nonnegative integer", key)
			}
		}
	case "access_control":
		mechanism := stringField(body, "mechanism")
		if (mechanism != "apparmor" && mechanism != "seccomp") || stringField(body, "schema_version") != AuditSchemaVersion || stringField(body, "audit_id") == "" || stringField(body, "decision") == "" {
			return fmt.Errorf("access_control payload requires versioned mechanism, audit_id and decision")
		}
	case "process_observed":
		if _, ok := numberField(body, "pid"); !ok {
			return fmt.Errorf("process_observed payload requires numeric pid")
		}
	case "file_open", "file_write", "secret_path":
		if !validRawPath(body) {
			return fmt.Errorf("%s payload requires a nonempty path or file without NUL", eventType)
		}
	case "network_connect", "metadata_ip", "private_cidr":
		if firstString(body, "dst", "dst_ip", "host") == "" {
			return fmt.Errorf("%s payload requires dst, dst_ip, or host", eventType)
		}
	case "abnormal_process_tree":
		if _, ok := numberField(body, "pid"); !ok && stringField(body, "command") == "" {
			return fmt.Errorf("abnormal_process_tree payload requires pid or command")
		}
	case "policy_verdict":
		if firstString(body, "decision", "verdict") == "" {
			return fmt.Errorf("policy_verdict payload requires decision or verdict")
		}
	case "resource_pressure":
		if firstString(body, "resource", "signal") == "" {
			return fmt.Errorf("resource_pressure payload requires resource or signal")
		}
	}
	return nil
}

func stringSlice(value any) []string {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil
		}
		out = append(out, text)
	}
	return out
}

func stringField(body map[string]any, key string) string {
	value, _ := body[key].(string)
	return strings.TrimSpace(value)
}

func firstString(body map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := stringField(body, key); value != "" {
			return value
		}
	}
	return ""
}

func numberField(body map[string]any, key string) (float64, bool) {
	value, ok := body[key].(float64)
	return value, ok
}

// validRawPath accepts the path/file field of a raw file telemetry event. Unlike
// the graph file-node logic (payloadPath in service.go), it permits absolute
// host paths and dot segments: openat arguments can legitimately contain both.
// Capturing a syscall argument does not authorize reading that path or identify
// a workspace artifact. Graph file-node constraints remain separate.
func validRawPath(body map[string]any) bool {
	for _, key := range []string{"path", "file"} {
		if path, ok := body[key].(string); ok && path != "" {
			return !strings.ContainsRune(path, '\x00')
		}
	}
	return false
}
