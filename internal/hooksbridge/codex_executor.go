package hooksbridge

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/correlation"
)

type CodexExecutorRegistration struct {
	Run                 string                `json:"run_id"`
	Session             string                `json:"session_id"`
	Host                string                `json:"host_id"`
	Cgroup              string                `json:"cgroup_id"`
	Observer            string                `json:"observer_instance"`
	Path                string                `json:"executable_path"`
	SHA256              string                `json:"executable_sha256"`
	HostReceipt         codexexec.HostReceipt `json:"host_receipt,omitzero"`
	Event               string                `json:"-"`
	KernelArgumentsOnly bool                  `json:"-"`
}
type CodexExecutorEffect struct {
	ID   string `json:"event_id"`
	Type string `json:"event_type"`
}
type CodexExecutorLaunch struct {
	Call       string                `json:"tool_call_id"`
	Turn       string                `json:"turn_id"`
	Terminal   string                `json:"terminal_handle"`
	Handle     string                `json:"executor_handle"`
	Worker     string                `json:"worker_process_instance_id"`
	Root       string                `json:"launch_process_instance_id"`
	ShellBasis string                `json:"shell_launch_basis,omitempty"`
	NativeRefs []string              `json:"dispatch_object_refs"`
	KernelRefs []string              `json:"kernel_event_refs"`
	Effects    []CodexExecutorEffect `json:"effects"`
}
type CodexExecutorReport struct {
	Rule                string                `json:"rule"`
	Status              string                `json:"status"`
	Run                 string                `json:"run_id"`
	Session             string                `json:"session_id"`
	Observer            string                `json:"registered_observer_instance"`
	ReceiptHash         string                `json:"receipt_file_sha256"`
	KernelArgumentsOnly bool                  `json:"kernel_arguments_only,omitempty"`
	RegistrationRef     string                `json:"registration_ref,omitempty"`
	Launches            []CodexExecutorLaunch `json:"launches"`
	Issues              []string              `json:"issues,omitempty"`
}

// The operator registers the session and supervisor out of band. A receipt by
// itself never promotes a logical terminal number to an OS process identity.
func ReadCodexExecutor(tx *sql.Tx, reg CodexExecutorRegistration, input io.Reader) (CodexExecutorReport, error) {
	return (&codexRunRead{}).read(tx, reg, input)
}

// Scoped to one read transaction and one Run. Multiple registered sessions
// share the kernel scan, and each session's dispatch records are read once.
type codexRunRead struct {
	loaded bool
	events []correlationEvent
	issue  string
	routes map[string]map[string]agentcontext.CodexExecutionRoute
}

func (view *codexRunRead) read(tx *sql.Tx, reg CodexExecutorRegistration, input io.Reader) (CodexExecutorReport, error) {
	report := CodexExecutorReport{Rule: codexexec.Rule, Status: "unresolved", Run: reg.Run, Session: reg.Session, Observer: reg.Observer, Launches: []CodexExecutorLaunch{}}
	report.KernelArgumentsOnly = reg.KernelArgumentsOnly
	if reg.HostReceipt != (codexexec.HostReceipt{}) {
		if reg.HostReceipt.Schema != codexexec.HostSchema {
			return report, errors.New("unsupported host registration schema")
		}
		data, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
		if err != nil {
			return report, err
		}
		h := reg.HostReceipt
		connection, err := codexexec.SealedConnection(data, h.Boot, h.Observer.Namespace, reg.SHA256)
		if err != nil || connection != h.Connection || fmt.Sprintf("%x", sha256.Sum256(data)) != h.Digest {
			return report, errors.New("host registration and sealed receipts differ")
		}
		input = bytes.NewReader(data)
		if !view.loaded {
			view.events, view.issue, err = readExecutorKernel(tx, reg.Run)
			if err != nil {
				return report, err
			}
			view.loaded = true
			view.routes = make(map[string]map[string]agentcontext.CodexExecutionRoute)
		}
		instance, e := resolveHostObserver(reg, view.events)
		if view.issue != "" || e != nil || reg.Observer != "" && instance != reg.Observer {
			if reg.Observer == "" {
				if view.issue != "" {
					return report, fmt.Errorf("incomplete host registration evidence: %s", view.issue)
				}
				return report, e
			}
			report.ReceiptHash = h.Digest
			report.Issues = []string{"registered_host_generation_unavailable"}
			return report, nil
		}
		reg.Observer = instance
		report.Observer = instance
	}
	parts := strings.Split(reg.Observer, ":")
	if len(parts) != 3 {
		return report, errors.New("a canonical observer process instance is required")
	}
	pid, _ := strconv.ParseInt(parts[1], 10, 64)
	bin, err := hex.DecodeString(reg.SHA256)
	if reg.Run == "" || reg.Session == "" || reg.Host == "" || reg.Cgroup == "" || !path.IsAbs(reg.Path) || path.Clean(reg.Path) != reg.Path ||
		err != nil || len(bin) != 32 || reg.SHA256 != hex.EncodeToString(bin) || correlation.CanonicalProcessInstance(reg.Observer, pid) != reg.Observer {
		return report, errors.New("invalid execution registration")
	}
	origin, valid := correlation.CaptureOrigin([]map[string]any{{"host_id": reg.Host, "boot_id": parts[0], "process_instance_id": reg.Observer}}, pid)
	if !valid || origin == "" {
		return report, errors.New("invalid observer origin")
	}
	data, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	if err != nil {
		return report, err
	}
	if len(data) > 1<<20 {
		return report, errors.New("executor receipt input exceeds limit")
	}
	report.ReceiptHash = fmt.Sprintf("%x", sha256.Sum256(data))
	var receipts []codexexec.Receipt
	connection, schema := "", ""
	closed := false
	digest := sha256.New()
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var r codexexec.Receipt
		if closed || json.Unmarshal(line, &r) != nil || (r.Schema != codexexec.Schema && r.Schema != codexexec.SchemaV1) || (schema != "" && schema != r.Schema) || r.Boot != parts[0] || r.Binary != reg.SHA256 || r.Connection == "" || (connection != "" && connection != r.Connection) {
			return report, errors.New("invalid or out-of-scope executor receipt")
		}
		schema = r.Schema
		if schema == codexexec.SchemaV1 {
			report.Rule = codexexec.RuleV1
		}
		if r.State == "connection_closed" {
			if r.Handle != "" || r.Marker != "" || r.Shell != nil || r.Records != len(receipts) || r.RecordsHash != hex.EncodeToString(digest.Sum(nil)) {
				return report, errors.New("executor receipt sequence mismatch")
			}
			closed = true
			continue
		}
		if len(receipts) >= codexexec.MaxRecords || r.Handle == "" || r.PID <= 0 || r.Ticks == 0 || r.PIDNamespace == "" {
			return report, errors.New("invalid executor start receipt")
		}
		t, ok := codexexec.LogicalHandle(r.Handle)
		m := r.ExpectedMarker()
		if !ok || t != r.Terminal || m == "" || m != r.Marker || (connection != "" && connection != r.Connection) {
			return report, errors.New("executor handle commitment mismatch")
		}
		connection = r.Connection
		digest.Write(line)
		digest.Write([]byte{'\n'})
		receipts = append(receipts, r)
	}
	if !closed {
		report.Issues = []string{"executor_connection_not_sealed"}
		return report, nil
	}
	if len(receipts) == 0 {
		report.Issues = []string{"no_executor_receipts"}
		return report, nil
	}
	if !view.loaded {
		view.events, view.issue, err = readExecutorKernel(tx, reg.Run)
		if err != nil {
			return report, err
		}
		view.loaded = true
		view.routes = make(map[string]map[string]agentcontext.CodexExecutionRoute)
	}
	if view.issue != "" {
		report.Issues = []string{view.issue}
		return report, nil
	}
	routes, seen := view.routes[reg.Session]
	if !seen {
		routes, err = agentcontext.ReadCodexExecutionRoutes(tx, reg.Run, reg.Session)
		if err != nil {
			return report, err
		}
		view.routes[reg.Session] = routes
	}
	return matchCodexExecutor(reg, origin, receipts, routes, view.events, report), nil
}

func readExecutorKernel(tx *sql.Tx, run string) ([]correlationEvent, string, error) {
	read := CorrelationReport{InputComplete: true}
	const where = ` FROM events WHERE run_id=? AND source='agentprov_ebpf' AND event_type IN
	('execve','process_observed','process_exit','file_open','file_write','file_unlink','file_rename','secret_path','network_connect','dns_query','metadata_ip','private_cidr','syscall_result')`
	events, err := readProcessRows(tx, run, where, &read, true)
	if err != nil {
		return nil, "", err
	}
	if !read.InputComplete || read.InvalidEvents > 0 || read.UnknownScopeEvents > 0 {
		return nil, "kernel_evidence_incomplete", nil
	}
	// Existing persisted call ownership is a veto as well, including derived edges
	// that were not written into events.tool_call_id.
	owners, err := tx.Query(`SELECT to_id,from_id FROM graph_edges WHERE run_id=? AND edge_type IN ('agent_syscall','runtime_tool_call_event') LIMIT ?`, run, maxCorrelationEvents+1)
	if err != nil {
		return nil, "", err
	}
	defer owners.Close()
	byID := make(map[string]*correlationEvent, len(events))
	for i := range events {
		byID["runtime_event/"+events[i].id] = &events[i]
	}
	count := 0
	for owners.Next() {
		var id, call string
		if err := owners.Scan(&id, &call); err != nil {
			return nil, "", err
		}
		count++
		if count > maxCorrelationEvents {
			return nil, "existing_claim_input_limit", nil
		}
		if e := byID[id]; e != nil {
			if call == "" || (e.assignedCall != "" && e.assignedCall != call) {
				e.ambiguousExec = true
			} else {
				e.assignedCall = call
			}
		}
	}
	if err := owners.Err(); err != nil {
		return nil, "", err
	}
	return events, "", nil
}

func matchCodexExecutor(reg CodexExecutorRegistration, origin string, receipts []codexexec.Receipt, routes map[string]agentcontext.CodexExecutionRoute, events []correlationEvent, report CodexExecutorReport) CodexExecutorReport {
	type lifetime struct {
		events  []*correlationEvent
		invalid bool
	}
	gens := map[string]*lifetime{}
	children := map[string]map[string]bool{}
	for i := range events {
		e := &events[i]
		if e.scope.source != "agentprov_ebpf" || e.scope.origin != origin || e.scope.instance == "" {
			continue
		}
		g := gens[e.scope.instance]
		if g == nil {
			g = &lifetime{}
			gens[e.scope.instance] = g
		}
		g.events = append(g.events, e)
		if e.scope.cgroup != reg.Cgroup || e.nativeTick == 0 {
			g.invalid = true
		}
		if (e.kernelFork || e.typ == "execve") && correlation.RelatedProcessLifetime(e.parentInstance, e.scope.instance) {
			if children[e.parentInstance] == nil {
				children[e.parentInstance] = map[string]bool{}
			}
			children[e.parentInstance][e.scope.instance] = true
		}
	}
	issue := func(s string) {
		if !slices.Contains(report.Issues, s) {
			report.Issues = append(report.Issues, s)
		}
	}
	unique := func(g *lifetime, predicate func(*correlationEvent) bool) *correlationEvent {
		if g == nil || g.invalid {
			return nil
		}
		var found *correlationEvent
		for _, e := range g.events {
			if predicate(e) {
				if found != nil {
					return nil
				}
				found = e
			}
		}
		return found
	}
	live := func(g *lifetime, anchor *correlationEvent, tick uint64) bool {
		if tick <= anchor.nativeTick {
			return false
		}
		for _, e := range g.events {
			if e.id != anchor.id && (e.typ == "execve" || e.typ == "process_exit") && e.nativeTick >= anchor.nativeTick && e.nativeTick <= tick {
				return false
			}
		}
		return true
	}
	fork := func(parent string) func(*correlationEvent) bool {
		return func(e *correlationEvent) bool {
			return e.kernelFork && e.parentInstance == parent && correlation.RelatedProcessLifetime(parent, e.scope.instance)
		}
	}
	observer := gens[reg.Observer]
	oe := unique(observer, func(e *correlationEvent) bool { return nativeClient(e, "agentprov-codex-observer") })
	if oe == nil {
		issue("registered_observer_not_observed")
		return report
	}
	count := map[string]int{}
	for _, r := range receipts {
		count[r.Handle]++
	}
	for _, r := range receipts {
		if count[r.Handle] != 1 || r.State != "start_accepted" {
			if r.State == "execution_modified" {
				issue("execution_modified")
			}
			issue("unconfirmed_or_reused_handle")
			continue
		}
		route, ok := routes[r.Terminal]
		if !ok {
			issue("missing_or_conflicting_dispatch")
			continue
		}
		var we, wf *correlationEvent
		workers := 0
		for name := range children[reg.Observer] {
			g := gens[name]
			matches := func(e *correlationEvent) bool {
				return e.typ == "execve" && e.parentInstance == reg.Observer && e.image != nil && e.image.complete && e.image.path == reg.Path && slices.Equal(e.image.argv, []string{r.Marker + "/codex", "exec-server", "--listen", "stdio"})
			}
			for _, e := range g.events {
				if matches(e) {
					workers++
				}
			}
			w := unique(g, matches)
			f := unique(g, fork(reg.Observer))
			if w != nil && f != nil && w.nativeTick > f.nativeTick && live(observer, oe, w.nativeTick) {
				we, wf = w, f
			}
		}
		if workers != 1 || we == nil {
			issue("dedicated_worker_not_unique")
			continue
		}
		wg := gens[we.scope.instance]
		kids := children[we.scope.instance]
		if len(kids) != 1 {
			issue("launch_child_not_unique")
			continue
		}
		for name := range kids {
			cg := gens[name]
			root := unique(cg, func(e *correlationEvent) bool {
				return e.typ == "execve" && e.parentInstance == we.scope.instance && executorShellBasis(e, r, reg.KernelArgumentsOnly) != ""
			})
			cf := unique(cg, fork(we.scope.instance))
			if root == nil || cf == nil || cf.nativeTick >= root.nativeTick || !live(wg, we, cf.nativeTick) {
				issue("shell_launch_unconfirmed")
				continue
			}
			bad := false
			var stop uint64
			for _, e := range cg.events {
				if e.ambiguousExec || e.assignedCall != "" && e.assignedCall != route.Call || e.typ == "execve" && e.id != root.id && e.nativeTick <= root.nativeTick {
					bad = true
				}
				if e.typ == "process_exit" && (stop == 0 || e.nativeTick < stop) {
					stop = e.nativeTick
				}
			}
			if bad {
				issue("conflicting_process_ownership")
				continue
			}
			l := CodexExecutorLaunch{Call: route.Call, Turn: route.Turn, Terminal: r.Terminal, Handle: r.Handle, Worker: we.scope.instance, Root: name,
				NativeRefs: []string{route.StartRef, route.EndRef}, KernelRefs: []string{oe.id, wf.id, we.id, cf.id, root.id}, Effects: []CodexExecutorEffect{}}
			if r.Schema == codexexec.Schema {
				l.ShellBasis = executorShellBasis(root, r, reg.KernelArgumentsOnly)
			}
			for _, e := range cg.events {
				if (reg.Event == "" || e.id == reg.Event) && e.scope == root.scope && e.parentInstance == we.scope.instance && physicalEffect(e) &&
					e.nativeTick >= root.nativeTick && (stop == 0 || e.nativeTick < stop) && (e.syscallStart == 0 || e.syscallStart >= root.nativeTick) {
					l.Effects = append(l.Effects, CodexExecutorEffect{ID: e.id, Type: e.typ})
				}
			}
			if len(l.Effects) > 0 {
				report.Launches = append(report.Launches, l)
			}
		}
	}
	sort.Strings(report.Issues)
	sort.Slice(report.Launches, func(i, j int) bool { return report.Launches[i].Handle < report.Launches[j].Handle })
	if len(report.Launches) > 0 {
		report.Status = "supported"
		if len(report.Issues) > 0 {
			report.Status = "partial"
		}
	}
	if len(report.Launches) == 0 && len(report.Issues) == 0 {
		issue("no_supported_event")
	}
	return report
}

func executorShellBasis(e *correlationEvent, r codexexec.Receipt, kernelOnly bool) string {
	if r.Schema != codexexec.Schema || r.Shell == nil {
		if e.oneShot {
			return "kernel_arguments"
		}
		return ""
	}
	s := r.Shell
	if e.oneShot && e.image != nil && e.image.path == s.Program && len(e.image.argv) == 3 &&
		e.image.argv[0] == s.Program && e.image.argv[1] == s.Mode {
		return "kernel_arguments"
	}
	if !kernelOnly && e.imageWithoutArgs != "" && e.imageWithoutArgs == s.Program {
		return "accepted_direct_request_and_kernel_image"
	}
	return ""
}
