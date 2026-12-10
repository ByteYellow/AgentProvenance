package hooksbridge

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
)

const (
	CorrelationMethod         = correlation.AppProcessMethod
	CorrelationConfidence     = correlation.AppProcessConfidence
	maxCorrelationEvents      = 1000000
	maxCorrelationCalls       = 10000
	maxCorrelationBytes       = 64 << 20
	maxCorrelationEventBytes  = 256 << 20 // Expanded v2 workspace-read batches can exceed 64 MiB raw JSON while each row stays bounded and streamed.
	maxCorrelationComparisons = 2000000
)

type CorrelationReport struct {
	SchemaVersion      string   `json:"schema_version"`
	RunID              string   `json:"run_id"`
	Method             string   `json:"method"`
	Confidence         float64  `json:"confidence"`
	Status             string   `json:"status"`
	InputComplete      bool     `json:"input_complete"`
	ObservedAt         string   `json:"observed_at"`
	Ref                string   `json:"ref,omitempty"`
	ToolCalls          int      `json:"tool_calls"`
	UnclockedCalls     int      `json:"unclocked_calls"`
	RuntimeEvents      int      `json:"runtime_events"`
	ExecEvents         int      `json:"exec_events"`
	MatchedExecs       int      `json:"matched_execs"`
	InheritedExecs     int      `json:"inherited_execs"`
	GenerationEdges    int      `json:"native_generation_edges,omitempty"`
	ClaudeLaunchEdges  int      `json:"claude_shell_launch_edges,omitempty"`
	InProcessEdges     int      `json:"claude_inprocess_edges,omitempty"`
	InProcessAmbiguous int      `json:"claude_inprocess_ambiguous,omitempty"`
	ResidentEdges      int      `json:"resident_executor_edges,omitempty"`
	ResidentAmbiguous  int      `json:"resident_executor_ambiguous,omitempty"`
	RuntimeT2Edges     int      `json:"runtime_t2_edges,omitempty"`
	RuntimeT2Ambiguous int      `json:"runtime_t2_ambiguous,omitempty"`
	TerminalEdges      int      `json:"codex_terminal_edges,omitempty"`
	PhysicalLaunches   int      `json:"native_physical_launches,omitempty"`
	PhysicalEffects    int      `json:"native_physical_launch_effects,omitempty"`
	AmbiguousExecs     int      `json:"ambiguous_execs"`
	UnknownScopeEvents int      `json:"unknown_scope_events"`
	InvalidEvents      int      `json:"invalid_events"`
	Edges              int      `json:"edges"`
	Issues             []string `json:"issues,omitempty"`
}

type correlationCall struct {
	id, command string
	start, end  time.Time
}

type processScope struct {
	source, origin, cgroup, container string
	instance                          string
	pid                               int64
}

type correlationEvent struct {
	id, typ, command string
	parentInstance   string
	scope            processScope
	ppid             int64
	at               time.Time
	truncated        bool
	nativeTick       uint64
	nativeBirth      uint64
	syscallStart     uint64
	birthLower       time.Time
	ambiguousExec    bool
	oneShot, result  bool
	kernelFork       bool
	exitOK           bool
	assignedCall     string
	image            *nativeImage
	imageWithoutArgs string
	lookup           lookupEvidence
	filePath         string
	fileMode         string
	handoffRef       string
}

type processOwner struct {
	call   correlationCall
	anchor string
	start  time.Time
	depth  int
}

type correlationLink struct{ call, event, anchor, prefix string }

// CorrelateSyscalls retains the existing entry point. The detailed variant
// exposes ambiguity and coverage without converting either into a guessed edge.
func CorrelateSyscalls(db *sql.DB, runID string) (int, error) {
	r, err := CorrelateSyscallsWithReport(db, runID)
	return r.Edges, err
}

// CorrelateSyscallsWithReport rebuilds only agent_syscall edges in one database
// snapshot/transaction. Scope association is already recorded by ingestion;
// this pass adds a weaker app-to-process inference, never kernel-certified intent.
func CorrelateSyscallsWithReport(db *sql.DB, runID string) (CorrelationReport, error) {
	r := CorrelationReport{SchemaVersion: "agentprovenance.runtime_correlation/v1", RunID: runID,
		Method: CorrelationMethod, Confidence: CorrelationConfidence, Status: "failed", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	err := store.WithTx(context.Background(), db, func(tx *sql.Tx) error {
		var err error
		r, err = CorrelateSyscallsTx(tx, runID)
		return err
	})
	if err != nil {
		r.Status, r.Edges = "failed", 0
		return r, err
	}
	return r, nil
}

// CorrelateSyscallsTx rebuilds attribution inside a caller-owned transaction.
// The caller must commit the complete analysis or roll back on any error.
func CorrelateSyscallsTx(tx *sql.Tx, runID string) (CorrelationReport, error) {
	r := CorrelationReport{SchemaVersion: "agentprovenance.runtime_correlation/v1", RunID: runID,
		Method: CorrelationMethod, Confidence: CorrelationConfidence, Status: "failed", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if strings.TrimSpace(runID) == "" {
		return r, fmt.Errorf("runtime correlation requires run_id")
	}
	calls, err := readCorrelationCalls(tx, runID, &r)
	if err != nil {
		return r, err
	}
	events, err := readCorrelationEvents(tx, runID, &r)
	if err != nil {
		return r, err
	}
	r.InputComplete = true
	links, err := associateProcesses(calls, events, &r)
	if err != nil {
		return r, err
	}
	supplement := sync.OnceValues(func() ([]correlationEvent, error) {
		// These records do not consume the original v3 launch/event input budget.
		const where = ` FROM events WHERE run_id=? AND source='agentprov_ebpf'
			AND (event_type='syscall_result' OR COALESCE(tool_call_id,'')!='')`
		return readProcessRows(tx, runID, where, &r, true)
	})
	terminal := terminalEvidence{tx: tx, run: runID, used: map[string]terminalSupport{}}
	native, err := nativeGenerationLinks(calls, events, links, supplement, &terminal, &r)
	if err != nil {
		return r, err
	}
	r.GenerationEdges = len(native) - r.TerminalEdges
	links = append(links, native...)
	claude, proofs, err := claudeLaunchLinks(tx, runID, calls, events, links, supplement, &r)
	if err != nil {
		return r, err
	}
	r.ClaudeLaunchEdges = len(claude)
	links = append(links, claude...)
	physical, err := physicalLaunchEdges(tx, runID, calls, events, links, proofs, supplement, &r)
	if err != nil {
		return r, err
	}
	missing, err := workspaceMissingLinks(tx, runID, calls, events, links, supplement, &r)
	if err != nil {
		return r, err
	}
	links = append(links, missing...)
	inproc, err := claudeInProcessLinks(tx, runID, calls, events, links, supplement, &r)
	if err != nil {
		return r, err
	}
	links = append(links, inproc...)
	resident, err := residentExecutorLinks(tx, runID, calls, events, links, supplement, &r)
	if err != nil {
		return r, err
	}
	links = append(links, resident...)
	runtimeT2, err := runtimeHandoffLinks(tx, runID, events, links, &r)
	if err != nil {
		return r, err
	}
	links = append(links, runtimeT2...)
	if _, err := tx.Exec(`DELETE FROM graph_edges WHERE run_id=? AND edge_type=?`, runID, EdgeAgentSyscall); err != nil {
		return r, err
	}
	stmt, err := tx.Prepare(`INSERT INTO graph_edges (id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES (?,?,?,?,?,?,?)`)
	if err != nil {
		return r, err
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec("DELETE FROM graph_edges WHERE run_id=? AND edge_type IN (?,?,?,?) AND id LIKE ?", runID, correlation.LaunchEffect, correlation.LaunchParent, correlation.LaunchDeclaration, correlation.LaunchInput, correlation.NativeLaunchPrefix+"%"); err != nil {
		return r, err
	}
	if _, err := tx.Exec("DELETE FROM graph_edges WHERE run_id=? AND edge_type=? AND (id LIKE ? OR id LIKE ?)", runID, correlation.LaunchChildEffect, correlation.NativeChildLaunchPrefix+"%", correlation.LegacyChildLaunchPrefix+"%"); err != nil {
		return r, err
	}
	for _, e := range physical {
		if err := e.persist(stmt, runID, now); err != nil {
			return r, err
		}
	}
	if err := terminal.persist(stmt, now); err != nil {
		return r, err
	}
	args := []any{runID, correlation.NativeShellProofType}
	for _, rule := range correlation.ClaudeShellRules() {
		args = append(args, rule.Prefix+"proof-%")
	}
	filter := "id LIKE ?" + strings.Repeat(" OR id LIKE ?", len(args)-3)
	if _, err := tx.Exec("DELETE FROM graph_edges WHERE run_id=? AND edge_type=? AND ("+filter+")", args...); err != nil {
		return r, err
	}
	persistProof := func(prefix, source, from, to string) error {
		sum := sha256.Sum256([]byte(runID + "\x00" + source + "\x00" + from + "\x00" + to))
		_, err := stmt.Exec(prefix+"proof-"+hex.EncodeToString(sum[:]), runID, "runtime_event/"+from, "runtime_event/"+to, correlation.NativeShellProofType, source, now)
		return err
	}
	for _, proof := range proofs {
		source, from := proof.client, proof.shell
		if proof.first != "" {
			if err := persistProof(proof.prefix, source, from, proof.first); err != nil {
				return r, err
			}
			source, from = proof.exit, proof.first
		}
		if err := persistProof(proof.prefix, source, from, proof.child); err != nil {
			return r, err
		}
	}
	for _, link := range links {
		sum := sha256.Sum256([]byte(runID + "\x00" + link.call + "\x00" + link.event + "\x00" + link.anchor))
		id := link.prefix + hex.EncodeToString(sum[:])
		if _, err := stmt.Exec(id, runID, link.call, "runtime_event/"+link.event, EdgeAgentSyscall, link.anchor, now); err != nil {
			return r, err
		}
	}
	r.Edges, r.Status = len(links), "ok"
	if r.ExecEvents == 0 {
		r.Status = "no_input"
	} else if r.ToolCalls == 0 {
		r.Status = "empty"
	}
	if !r.InputComplete || r.UnclockedCalls+r.InvalidEvents+r.UnknownScopeEvents > 0 || r.MatchedExecs < r.ExecEvents {
		r.Status = "partial"
	}
	if r.AmbiguousExecs > 0 {
		r.Issues = append(r.Issues, "multiple_runtime_candidates")
		if r.MatchedExecs == 0 {
			r.Status = "ambiguous"
		}
	}
	if r.UnclockedCalls > 0 {
		r.Issues = append(r.Issues, "tool_time_not_recorded")
	}
	if r.UnknownScopeEvents > 0 {
		r.Issues = append(r.Issues, "runtime_scope_not_recorded")
	}
	if r.InvalidEvents > 0 {
		r.Issues = append(r.Issues, "runtime_time_or_payload_invalid")
	}
	if r.MatchedExecs < r.ExecEvents {
		r.Issues = append(r.Issues, "runtime_exec_unassociated")
	}
	return r, nil
}

func readCorrelationCalls(tx *sql.Tx, runID string, r *CorrelationReport) ([]correlationCall, error) {
	rows, err := tx.Query(`SELECT id,substr(command,1,65537),COALESCE(started_at,''),COALESCE(ended_at,'')
		FROM tool_calls WHERE run_id=? AND agent_id!='' AND command!='' ORDER BY id LIMIT ?`, runID, maxCorrelationCalls+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var calls []correlationCall
	commandBytes := 0
	for rows.Next() {
		var c correlationCall
		var start, end string
		if err := rows.Scan(&c.id, &c.command, &start, &end); err != nil {
			return nil, err
		}
		r.ToolCalls++
		commandBytes += len(c.command)
		if r.ToolCalls > maxCorrelationCalls || len(c.command) > 65536 || commandBytes > maxCorrelationBytes {
			return nil, fmt.Errorf("runtime correlation tool-input limit exceeded")
		}
		c.start, err = time.Parse(time.RFC3339Nano, start)
		if err != nil {
			r.UnclockedCalls++
			continue
		}
		if end == "" {
			r.UnclockedCalls++
			continue
		} else {
			c.end, err = time.Parse(time.RFC3339Nano, end)
			if err != nil || c.end.Before(c.start) {
				r.UnclockedCalls++
				continue
			}
		}
		calls = append(calls, c)
	}
	return calls, rows.Err()
}

func readCorrelationEvents(tx *sql.Tx, runID string, r *CorrelationReport) ([]correlationEvent, error) {
	const where = `
		FROM events WHERE run_id=? AND source IN ('agentprov_ebpf','native_runtime','tetragon_jsonl','falco_jsonl','filtered_telemetry','wrapper_runtime','loongcollector_jsonl')
		AND event_type IN ('execve','process_exit','secret_path','metadata_ip','private_cidr','network_connect','file_open','file_write','file_unlink','file_rename','dns_query')`
	return readProcessRows(tx, runID, where, r, false)
}

func readProcessRows(tx *sql.Tx, runID, where string, r *CorrelationReport, supplemental bool) ([]correlationEvent, error) {
	rows, err := tx.Query(`SELECT id,event_type,source,COALESCE(cgroup_id,''),COALESCE(container_id,''),COALESCE(pid,0),COALESCE(ppid,0),created_at,substr(payload,1,65537),COALESCE(tool_call_id,'')`+where+` ORDER BY id LIMIT ?`, runID, maxCorrelationEvents+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []correlationEvent
	type unsafePID struct {
		source string
		pid    int64
	}
	unsafe := map[unsafePID]bool{}
	bytes, count := 0, 0
	for rows.Next() {
		var e correlationEvent
		var ts, raw string
		if err := rows.Scan(&e.id, &e.typ, &e.scope.source, &e.scope.cgroup, &e.scope.container, &e.scope.pid, &e.ppid, &ts, &raw, &e.assignedCall); err != nil {
			return nil, err
		}
		count++
		if !supplemental {
			r.RuntimeEvents++
		}
		if !supplemental && e.typ == "execve" {
			r.ExecEvents++
		}
		bytes += len(raw)
		if count > maxCorrelationEvents || bytes > maxCorrelationEventBytes || len(raw) > 65536 {
			if supplemental {
				r.InputComplete = false
				r.Issues = append(r.Issues, "native_generation_input_limit")
				return nil, nil
			}
			return nil, fmt.Errorf("runtime correlation event-input limit exceeded")
		}
		var payload map[string]any
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.UseNumber()
		parseErr := decoder.Decode(&payload)
		e.at, err = time.Parse(time.RFC3339Nano, ts)
		knownScope := e.scope.pid > 0 && (e.scope.cgroup != "" || e.scope.container != "")
		if err != nil || parseErr != nil || strings.TrimSpace(raw[decoder.InputOffset():]) != "" || !knownScope {
			if !knownScope {
				r.UnknownScopeEvents++
			} else {
				r.InvalidEvents++
			}
			if e.typ == "execve" || e.typ == "process_exit" {
				unsafe[unsafePID{e.scope.source, e.scope.pid}] = true
			}
			continue
		}
		inner := mapAt(payload, "payload")
		layers := []map[string]any{mapAt(inner, "raw"), inner, mapAt(payload, "raw"), payload}
		e.handoffRef = correlation.ResidentHandoffRef(layers...)
		var validOrigin bool
		var commitment string
		var unavailable, installed bool
		e.scope.origin, validOrigin = correlation.CaptureOrigin(layers, e.scope.pid)
		invalidInstance := !validOrigin
		for _, layer := range layers {
			if layer["exec_arguments_source"] == "installed_vector" {
				installed = true
			} else if layer["argv_entry_incomplete"] == true {
				unavailable = true
			}
			if digest, exists := layer["argv_commitment"]; exists && e.typ == "execve" && e.scope.source == "agentprov_ebpf" {
				value, ok := digest.(string)
				invalidInstance = invalidInstance || !ok || value == "" || commitment != "" && value != commitment
				commitment = value
			}
			if e.scope.source == "agentprov_ebpf" {
				if raw := strArg(layer, "process_instance_id"); raw != "" {
					instance := correlation.CanonicalProcessInstance(raw, e.scope.pid)
					invalidInstance = invalidInstance || instance == "" || (e.scope.instance != "" && e.scope.instance != instance)
					e.scope.instance = instance
				}
				if value, exists := layer["parent_process_instance_id"]; exists {
					raw, ok := value.(string)
					if !ok {
						invalidInstance = true
					} else if raw != "" {
						parent := correlation.CanonicalProcessInstance(raw, e.ppid)
						invalidInstance = invalidInstance || parent == "" || (e.parentInstance != "" && e.parentInstance != parent)
						e.parentInstance = parent
					}
				}
			}
			if e.command == "" {
				e.command = strArg(layer, "command", "cmdline")
				if e.command != "" {
					if observed, ok := layer["command"].(string); ok && e.typ == "execve" && e.scope.source == "agentprov_ebpf" && strings.TrimSpace(observed) != "" {
						// Native generation checks compare the captured command with argv byte for byte.
						e.command = observed
					}
					e.truncated, _ = layer["argv_truncated"].(bool)
				}
			}
			if e.filePath == "" {
				e.filePath = strArg(layer, "path", "file_path", "new_path")
			}
			if e.fileMode == "" {
				e.fileMode = strArg(layer, "mode")
			}
		}
		if !invalidInstance && e.scope.source == "agentprov_ebpf" {
			readNativeGeneration(&e, layers)
			e.readLookupEvidence(layers, runID)
			// Script proofs check installed operands separately. The abbreviated
			// entry must never be used as a direct command or shell anchor.
			if e.image.script() {
				e.oneShot = false
			} else if e.typ == "execve" && (unavailable || installed && e.image == nil) {
				// A later unreadable slot invalidates the command, not a fully
				// witnessed client executable. Retain only its parent role.
				i := e.image
				if installed || !e.truncated || i == nil || i.complete || len(i.argv) < 2 ||
					len(i.argv[0]) >= 31 || i.argv[0] != i.path || e.command != strings.Join(i.argv, " ") ||
					!(nativeClient(&e, "claude") || nativeClient(&e, "codex")) {
					e.image = nil
				} else {
					e.image = &nativeImage{path: i.path, argv: i.argv[:1:1]}
				}
				e.command, e.oneShot = "", false
			}
			invalidInstance = commitment != "" && (e.image == nil || e.image.commitment != commitment)
		}
		if invalidInstance {
			r.InvalidEvents++
			if e.typ == "execve" || e.typ == "process_exit" {
				unsafe[unsafePID{e.scope.source, e.scope.pid}] = true
			}
			continue
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// An unlocated exec/exit makes that source's PID lifetime uncertain. Do not
	// propagate through a lifecycle gap using the nearest remaining event.
	filtered := events[:0]
	for _, e := range events {
		if !unsafe[unsafePID{e.scope.source, e.scope.pid}] {
			filtered = append(filtered, e)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].at.Equal(filtered[j].at) {
			return filtered[i].id < filtered[j].id
		}
		return filtered[i].at.Before(filtered[j].at)
	})
	return filtered, nil
}

func associateProcesses(calls []correlationCall, events []correlationEvent, r *CorrelationReport) ([]correlationLink, error) {
	active := map[processScope]processOwner{}
	literals := make(map[string][]string)
	type identity struct {
		source, origin, instance string
		pid                      int64
	}
	scopes := map[identity]processScope{}
	var links []correlationLink
	comparisons := 0
	for start := 0; start < len(events); {
		end := start + 1
		for end < len(events) && events[end].at.Equal(events[start].at) {
			end++
		}
		boundaries := map[identity]int{}
		for _, e := range events[start:end] {
			if e.typ == "execve" || e.typ == "process_exit" {
				key := identity{e.scope.source, e.scope.origin, e.scope.instance, e.scope.pid}
				boundaries[key]++
				if old, ok := scopes[key]; ok {
					delete(active, old)
					delete(scopes, key)
				}
				delete(active, e.scope)
			}
		}
		for i := start; i < end; i++ {
			e := events[i]
			key := identity{e.scope.source, e.scope.origin, e.scope.instance, e.scope.pid}
			if e.typ == "process_exit" {
				continue
			}
			if e.typ != "execve" {
				if owner, ok := active[e.scope]; ok && boundaries[key] == 0 && owner.start.Before(e.at) && !e.at.After(owner.call.end) {
					links = append(links, correlationLink{owner.call.id, e.id, owner.anchor, correlation.AppProcessEdgePrefix})
				}
				continue
			}
			if boundaries[key] != 1 {
				events[i].ambiguousExec = true
				r.AmbiguousExecs++
				continue
			}
			var candidate *correlationCall
			ambiguous := false
			for i := range calls {
				comparisons++
				if comparisons > maxCorrelationComparisons {
					return nil, fmt.Errorf("runtime correlation comparison limit exceeded")
				}
				c := &calls[i]
				if e.at.Before(c.start) || e.at.After(c.end) || !e.matchesCommand(c.command, literals) {
					continue
				}
				if candidate != nil {
					ambiguous = true
					break
				}
				candidate = c
			}
			parentScope := e.scope
			parentScope.pid = e.ppid
			parentScope.instance = e.parentInstance
			parent, inherited := active[parentScope]
			inherited = inherited && e.ppid > 0 && parent.start.Before(e.at) && !e.at.After(parent.call.end) && parent.depth < 64
			if e.scope.instance != "" || e.parentInstance != "" {
				inherited = inherited && correlation.RelatedProcessLifetime(e.parentInstance, e.scope.instance) && e.ppid != e.scope.pid
			}
			if candidate != nil && inherited && candidate.id != parent.call.id {
				ambiguous = true
			}
			if ambiguous {
				events[i].ambiguousExec = true
				r.AmbiguousExecs++
				continue
			}
			var owner processOwner
			linkAnchor := e.id
			// A matching script operand can veto a competing parent, but
			// needs the verified client and shell chain to start an owner.
			if candidate != nil && !e.image.script() {
				owner = processOwner{call: *candidate, anchor: e.id, start: e.at}
			} else if inherited {
				owner = processOwner{call: parent.call, anchor: e.id, start: e.at, depth: parent.depth + 1}
				linkAnchor = parent.anchor
				r.InheritedExecs++
			} else {
				continue
			}
			active[e.scope] = owner
			scopes[identity{e.scope.source, e.scope.origin, e.scope.instance, e.scope.pid}] = e.scope
			r.MatchedExecs++
			links = append(links, correlationLink{owner.call.id, e.id, linkAnchor, correlation.AppProcessEdgePrefix})
		}
		start = end
	}
	return links, nil
}

// Match literal commands without changing case or whitespace inside arguments.
// A known shell wrapper exposes the same command string; arbitrary substrings
// (for example a command printed by echo) are never treated as execution.
func commandMatches(actual, requested string, truncated bool) bool {
	a, b := strings.TrimSpace(actual), strings.TrimSpace(requested)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	program, rest, ok := strings.Cut(a, " ")
	if ok && (path.Base(program) == "bash" || path.Base(program) == "sh" || path.Base(program) == "zsh") {
		flag, command, ok := strings.Cut(rest, " ")
		if ok && (flag == "-c" || flag == "-lc") {
			a = command
		}
	}
	if a == b {
		return true
	}
	// Only a source-marked, possibly truncated argv may prefix-match. Two
	// tokens are required; the caller still needs a unique time-window candidate.
	return truncated && len(strings.Fields(a)) >= 2 && strings.HasPrefix(b, a)
}
