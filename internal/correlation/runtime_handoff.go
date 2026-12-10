package correlation

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	RuntimeHandoffSchema     = "agentprov.runtime_t2_handoff/v1"
	RuntimeHandoffEventType  = "runtime_t2_handoff"
	RuntimeHandoffEdgePrefix = "runtime-t2-"
	RuntimeHandoffMethod     = "runtime_t2_handoff/v1"
	// RuntimeHandoffPinDDL stores SHA-256 pins written only by trusted local
	// ingestion paths. Unpinned external imports cap at Inferred / Harness.
	RuntimeHandoffPinDDL = "CREATE TABLE IF NOT EXISTS local_runtime_t2_pins (run_id TEXT NOT NULL, event_id TEXT NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY(run_id, event_id))"
)

func RuntimeHandoffDigest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// RuntimeHandoffReceipt captures an in-process T2 dispatch handoff from a
// Python (asyncio / ThreadPoolExecutor) or Go (locked OS thread) runtime.
type RuntimeHandoffReceipt struct {
	Schema         string `json:"schema"`
	Runtime        string `json:"runtime"` // "python" | "go"
	Mode           string `json:"mode"`    // "asyncio_inline" | "thread_pool_executor" | "go_locked_thread" | "go_unbound"
	RunID          string `json:"run_id"`
	SessionID      string `json:"session_id,omitempty"`
	CallID         string `json:"call_id"`
	RequestID      string `json:"request_id,omitempty"`
	Generation     uint64 `json:"generation"`
	ProcessID      string `json:"process_id,omitempty"`
	PID            int    `json:"pid"`
	SubmitTID      uint64 `json:"submit_tid,omitempty"`
	WorkerTID      uint64 `json:"worker_tid"`
	LockedOSThread bool   `json:"locked_os_thread,omitempty"`
	GoroutineLabel string `json:"goroutine_label,omitempty"`
	Operation      string `json:"operation,omitempty"`
	Target         string `json:"target,omitempty"`
	SubmitNS       uint64 `json:"submit_ns,omitempty"`
	WorkerEnterNS  uint64 `json:"worker_enter_ns"`
	WorkerExitNS   uint64 `json:"worker_exit_ns"`
	ReceiptID      string `json:"receipt_id,omitempty"`
}

// RuntimeHandoffEvent is the OS-level syscall observation matched against
// in-process runtime handoff receipts.
type RuntimeHandoffEvent struct {
	EventID     string
	RunID       string
	ProcessID   string
	PID         int
	TID         uint64
	Operation   string
	Target      string
	MonotonicNS uint64
}

// RuntimeHandoffDecision is the fail-closed attribution outcome for an OS event.
type RuntimeHandoffDecision struct {
	Matched     bool
	Receipt     RuntimeHandoffReceipt
	Attribution Attribution
}

func normalizeHandoffTarget(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// ExtractRuntimeHandoffEventMeta extracts (tid, monotonic_ns, target) from a
// stored events.payload JSON document, handling both flat JSON payloads and
// wrapped sensor envelopes ({"raw": ...}, {"payload": {"raw": ...}}) as well as
// string-encoded uint64 fields produced by the Linux eBPF sensor.
func ExtractRuntimeHandoffEventMeta(payload string) (tid uint64, monotonicNS uint64, target string, ok bool) {
	if strings.TrimSpace(payload) == "" {
		return 0, 0, "", false
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(payload), &root); err != nil || root == nil {
		return 0, 0, "", false
	}
	layers := make([]map[string]any, 0, 4)
	if inner, isMap := root["payload"].(map[string]any); isMap {
		if raw, isRaw := inner["raw"].(map[string]any); isRaw {
			layers = append(layers, raw)
		}
		layers = append(layers, inner)
	}
	if raw, isRaw := root["raw"].(map[string]any); isRaw {
		layers = append(layers, raw)
	}
	layers = append(layers, root)

	parseU64 := func(v any) uint64 {
		switch x := v.(type) {
		case float64:
			if x > 0 {
				return uint64(x)
			}
		case string:
			if n, err := strconv.ParseUint(strings.TrimSpace(x), 10, 64); err == nil {
				return n
			}
		case json.Number:
			if n, err := strconv.ParseUint(strings.TrimSpace(x.String()), 10, 64); err == nil {
				return n
			}
		}
		return 0
	}
	for _, layer := range layers {
		if tid == 0 {
			if n := parseU64(layer["tid"]); n != 0 {
				tid = n
			} else if n := parseU64(layer["thread_id"]); n != 0 {
				tid = n
			}
		}
		if monotonicNS == 0 {
			if n := parseU64(layer["monotonic_ns"]); n != 0 {
				monotonicNS = n
			}
		}
		if target == "" {
			if s, isStr := layer["path"].(string); isStr && s != "" {
				target = s
			} else if s, isStr := layer["target"].(string); isStr && s != "" {
				target = s
			}
		}
	}
	return tid, monotonicNS, target, tid != 0 && monotonicNS != 0
}

func handoffOperationCompatible(receiptOp, eventOp string) bool {
	r := strings.ToLower(strings.TrimSpace(receiptOp))
	e := strings.ToLower(strings.TrimSpace(eventOp))
	if r == "" || e == "" || r == e {
		return true
	}
	// Allow canonical native telemetry event types to match specific read/write/connect receipts.
	switch e {
	case "file_open", "open", "openat":
		return r == "open_read" || r == "open_write" || r == "file_open" || r == "open" || r == "openat"
	case "file_write":
		return r == "open_write" || r == "file_write" || r == "write" || r == "openat_write" || r == "file_open" || r == "open" || r == "openat"
	case "secret_path":
		return r == "open_read" || r == "open_write" || r == "file_open" || r == "open" || r == "openat" || r == "secret_path"
	case "file_rename", "rename":
		return r == "rename" || r == "file_rename"
	case "file_unlink", "unlink":
		return r == "unlink" || r == "file_unlink"
	case "network_connect", "connect", "private_cidr", "metadata_ip":
		return r == "connect" || r == "network_connect"
	}
	return false
}

func runtimeReceiptValidBase(r RuntimeHandoffReceipt) bool {
	if r.Schema != RuntimeHandoffSchema || r.CallID == "" || r.Generation == 0 || r.PID <= 0 {
		return false
	}
	if r.Runtime != "python" && r.Runtime != "go" {
		return false
	}
	if r.WorkerEnterNS == 0 || r.WorkerExitNS < r.WorkerEnterNS {
		return false
	}
	return true
}

// ResolveRuntimeHandoff applies fail-closed T2 attribution for Python and Go
// in-process runtimes. It never guesses across unpinned Go M:N goroutine
// migration or overlapping worker brackets.
func ResolveRuntimeHandoff(ev RuntimeHandoffEvent, receipts []RuntimeHandoffReceipt) RuntimeHandoffDecision {
	coord := Coordinates{Mechanism: MechanismInProcess, Invocation: InvocationDirect, Location: LocationLocal}
	baseFail := func(grade Grade, reasons ...Diagnostic) RuntimeHandoffDecision {
		return RuntimeHandoffDecision{
			Attribution: Compose(Hop{
				Coordinates: coord,
				From:        "run/" + ev.RunID,
				To:          "event/" + ev.EventID,
				Grade:       grade,
				Origin:      Derived,
				Rule:        RuntimeHandoffMethod,
				Refs:        []string{ev.EventID},
				Reasons:     reasons,
			}),
		}
	}

	evTarget := normalizeHandoffTarget(ev.Target)
	if ev.EventID == "" || ev.RunID == "" || ev.PID <= 0 || ev.TID == 0 || ev.MonotonicNS == 0 {
		return baseFail(Unknown, MissingIdentity)
	}

	var valid []RuntimeHandoffReceipt
	unboundOverlap := 0
	for _, r := range receipts {
		if !runtimeReceiptValidBase(r) {
			continue
		}
		if r.RunID != "" && r.RunID != ev.RunID {
			continue
		}
		if r.PID != ev.PID {
			continue
		}
		if r.ProcessID != "" && ev.ProcessID != "" && r.ProcessID != ev.ProcessID {
			continue
		}
		if ev.MonotonicNS < r.WorkerEnterNS || ev.MonotonicNS > r.WorkerExitNS {
			continue
		}
		rTarget := normalizeHandoffTarget(r.Target)
		if rTarget != "" && evTarget != "" && rTarget != evTarget {
			continue
		}
		if !handoffOperationCompatible(r.Operation, ev.Operation) {
			continue
		}
		// Go M:N scheduler guard: an unlocked goroutine may migrate between OS threads.
		if r.Runtime == "go" && (!r.LockedOSThread || r.Mode == "go_unbound") {
			unboundOverlap++
			continue
		}
		if r.WorkerTID == 0 || r.WorkerTID != ev.TID {
			continue
		}
		valid = append(valid, r)
	}

	if len(valid) == 0 {
		if unboundOverlap > 1 {
			return baseFail(Ambiguous, SharedWorker, MissingIdentity)
		}
		if unboundOverlap == 1 {
			return baseFail(Unknown, SharedWorker, MissingIdentity)
		}
		return baseFail(Unknown, MissingIdentity)
	}

	// Ensure all valid matches agree on a single (CallID, Generation) pair.
	first := valid[0]
	for _, other := range valid[1:] {
		if other.CallID != first.CallID || other.Generation != first.Generation {
			return baseFail(Ambiguous, SharedWorker, MultipleCandidates)
		}
	}

	proc := ev.ProcessID
	if proc == "" {
		proc = fmt.Sprintf("pid:%d", ev.PID)
	}
	workerNode := fmt.Sprintf("worker/%s/%s/%d/gen:%d", first.Runtime, proc, first.WorkerTID, first.Generation)
	refs := []string{first.CallID}
	if first.ReceiptID != "" {
		refs = append([]string{first.ReceiptID}, refs...)
	}
	hop1 := Hop{
		Coordinates:  coord,
		From:         "tool/" + first.CallID,
		To:           workerNode,
		Grade:        Bound,
		Origin:       Executor,
		Verification: "checked",
		Rule:         RuntimeHandoffMethod,
		Refs:         refs,
	}
	hop2 := Hop{
		Coordinates:  coord,
		From:         workerNode,
		To:           "event/" + ev.EventID,
		Grade:        Verified,
		Origin:       Independent,
		Verification: "checked",
		Rule:         RuntimeHandoffMethod,
		Refs:         []string{ev.EventID},
	}
	return RuntimeHandoffDecision{
		Matched:     true,
		Receipt:     first,
		Attribution: Compose(hop1, hop2),
	}
}

// VerifyRuntimeHandoff re-reads both the runtime_t2_handoff receipt event and
// target OS event from the selected database so selective exports that drop
// the receipt automatically downgrade to Unknown.
func VerifyRuntimeHandoff(db *sql.DB, runID, evID, callID, receiptEventID string) Attribution {
	coord := Coordinates{Mechanism: MechanismInProcess, Invocation: InvocationDirect, Location: LocationLocal}
	missing := Compose(Hop{
		Coordinates: coord,
		From:        "run/" + runID,
		To:          "event/" + evID,
		Grade:       Unknown,
		Origin:      Derived,
		Rule:        RuntimeHandoffMethod,
		Refs:        []string{evID},
		Reasons:     []Diagnostic{MissingIdentity},
	})
	if db == nil || runID == "" || evID == "" || callID == "" || receiptEventID == "" {
		return missing
	}

	var receiptRaw string
	err := db.QueryRow(
		`SELECT payload FROM events WHERE run_id=? AND id=? AND event_type=? AND length(payload)<=16384`,
		runID, receiptEventID, RuntimeHandoffEventType,
	).Scan(&receiptRaw)
	if err != nil {
		return missing
	}
	var receipt RuntimeHandoffReceipt
	if json.Unmarshal([]byte(receiptRaw), &receipt) != nil || !runtimeReceiptValidBase(receipt) {
		return missing
	}
	if receipt.CallID != callID {
		return missing
	}
	receipt.ReceiptID = receiptEventID

	var evType, procID, evSource, evPayload string
	var pid int
	err = db.QueryRow(
		`SELECT event_type, COALESCE(process_id,''), pid, payload FROM events WHERE run_id=? AND id=?`,
		runID, evID,
	).Scan(&evType, &procID, &pid, &evPayload)
	if err != nil {
		return missing
	}
	_ = db.QueryRow(`SELECT COALESCE(source,'') FROM events WHERE run_id=? AND id=?`, runID, evID).Scan(&evSource)
	tid, monotonicNS, target, _ := ExtractRuntimeHandoffEventMeta(evPayload)
	dec := ResolveRuntimeHandoff(RuntimeHandoffEvent{
		EventID:     evID,
		RunID:       runID,
		ProcessID:   procID,
		PID:         pid,
		TID:         tid,
		Operation:   evType,
		Target:      target,
		MonotonicNS: monotonicNS,
	}, []RuntimeHandoffReceipt{receipt})
	if !dec.Matched {
		return dec.Attribution
	}
	// If the run records tool_calls, require the claimed call_id to exist.
	var runToolCalls int
	if err := db.QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE run_id=?`, runID).Scan(&runToolCalls); err == nil && runToolCalls > 0 {
		var callExists int
		if err := db.QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE run_id=? AND id=?`, runID, callID).Scan(&callExists); err != nil || callExists == 0 {
			return missing
		}
	}
	hops := append([]Hop(nil), dec.Attribution.Hops...)
	// Only kernel-witnessed eBPF events (when source is recorded) may assert Hop 2 Verified / Independent.
	if len(hops) >= 2 && evSource != "" && evSource != "agentprov_ebpf" && evSource != "ebpf" {
		hops[1].Grade = Inferred
		hops[1].Origin = Derived
		hops[1].Verification = ""
	}
	// Trust boundary guard: only locally pinned receipts may assert Bound / Executor.
	// Tampered pins or unexpected DB errors fail closed to Unknown; unpinned
	// external imports (sql.ErrNoRows / missing pin table) cap at Inferred / Harness.
	var pinnedDigest string
	pinErr := db.QueryRow(
		`SELECT sha256 FROM local_runtime_t2_pins WHERE run_id=? AND event_id=?`,
		runID, receiptEventID,
	).Scan(&pinnedDigest)
	if pinErr == nil {
		if pinnedDigest != RuntimeHandoffDigest([]byte(receiptRaw)) {
			return missing
		}
		return Compose(hops...)
	}
	if errors.Is(pinErr, sql.ErrNoRows) || strings.Contains(pinErr.Error(), "no such table") {
		if len(hops) >= 1 {
			hops[0].Grade = Inferred
			hops[0].Origin = Harness
			hops[0].Verification = ""
			hops[0].Reasons = []Diagnostic{MissingDispatch}
		}
		return Compose(hops...)
	}
	return missing
}
