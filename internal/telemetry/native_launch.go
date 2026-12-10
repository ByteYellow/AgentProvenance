package telemetry

import (
	"database/sql"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

// NativeLaunchEvidence is separate from the recorded execution scope. The
// kernel observed one physical process; ownership by the application call is
// a versioned inference. No retry ordinal is manufactured from a single root.
type NativeLaunchEvidence struct {
	Status             string           `json:"status"`
	Rule               string           `json:"rule_version"`
	Harness            string           `json:"harness,omitempty"`
	Session            string           `json:"session_id,omitempty"`
	Call               string           `json:"tool_call_id,omitempty"`
	Host               string           `json:"host_id,omitempty"`
	Boot               string           `json:"boot_id,omitempty"`
	Cgroup             string           `json:"cgroup_id,omitempty"`
	PID                int64            `json:"pid,omitempty"`
	Instance           string           `json:"process_instance_id,omitempty"`
	PerformingInstance string           `json:"performing_process_instance_id,omitempty"`
	Root               string           `json:"root_event_id,omitempty"`
	Client             string           `json:"client_event_id,omitempty"`
	Corroboration      string           `json:"corroborating_event_id,omitempty"`
	Declaration        string           `json:"declaration_ref,omitempty"`
	Input              string           `json:"input_ref,omitempty"`
	ConflictRefs       []string         `json:"conflict_refs,omitempty"`
	Executor           *ExecutorSupport `json:"executor,omitempty"`
}

type ExecutorSupport struct {
	Rule         string   `json:"rule_version"`
	Registration string   `json:"registration_ref"`
	ReceiptHash  string   `json:"receipt_file_sha256"`
	Observer     string   `json:"observer_instance"`
	Worker       string   `json:"worker_instance"`
	Handle       string   `json:"executor_handle"`
	Terminal     string   `json:"terminal_handle"`
	Turn         string   `json:"turn_id"`
	ShellBasis   string   `json:"shell_launch_basis,omitempty"`
	DispatchRefs []string `json:"dispatch_object_refs"`
	KernelRefs   []string `json:"kernel_event_refs"`
}

type launchIdentity struct{ host, boot, instance, parent string }

func readLaunchIdentity(raw string, pid, ppid int64) launchIdentity {
	m, err := decodePayloadObject(raw)
	if err != nil {
		return launchIdentity{}
	}
	m = unwrapStoredPayload(m)
	s := func(key string) string { v, _ := m[key].(string); return v }
	i := correlation.CanonicalProcessInstance(s("process_instance_id"), pid)
	b := correlation.ProcessInstanceBootID(i, pid)
	if i == "" || !strings.EqualFold(s("boot_id"), b) || s("host_id") == "" {
		return launchIdentity{}
	}
	return launchIdentity{s("host_id"), b, i, correlation.CanonicalProcessInstance(s("parent_process_instance_id"), ppid)}
}

func nativeLaunchReadback(db *sql.DB, events []EventRecord) (map[string]*NativeLaunchEvidence, error) {
	result := map[string]*NativeLaunchEvidence{}
	runs := map[string][]EventRecord{}
	for _, e := range events {
		if e.RunID != "" && e.Source == "agentprov_ebpf" {
			runs[e.RunID] = append(runs[e.RunID], e)
		}
	}
	for run, list := range runs {
		var present bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM graph_edges WHERE run_id=? AND edge_type IN ('native_launch_effect','native_launch_child_effect'))`, run).Scan(&present); err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		for len(list) > 0 {
			n := min(len(list), 128)
			group := list[:n]
			list = list[n:]
			wanted := make(map[string]EventRecord, n)
			params := []any{run}
			for _, e := range group {
				wanted[e.ID] = e
				params = append(params, "runtime_event/"+e.ID)
			}
			rows, err := db.Query(launchReadSQL+"("+strings.TrimSuffix(strings.Repeat("?,", n), ",")+")", params...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var event, call, root, client, child, decl, input, session, tool, rpayload, cpayload, cgroup, clientGroup string
				var pid, ppid, clientPID, childPID, childPPID int64
				var kind, childGroup, childPayload, edgeID string
				var sequence bool
				var first, firstPayload, exitPayload string
				var firstPID int64
				if err := rows.Scan(&event, &call, &root, &client, &child, &decl, &input, &session, &tool, &pid, &ppid, &cgroup, &rpayload, &clientPID, &clientGroup, &cpayload,
					&kind, &childPID, &childPPID, &childGroup, &childPayload, &edgeID, &sequence, &first, &firstPID, &firstPayload, &exitPayload); err != nil {
					rows.Close()
					return nil, err
				}
				rule := correlation.NativeLaunchRule
				if kind == correlation.LaunchChildEffect {
					rule = correlation.NativeChildLaunchRule
					if strings.HasPrefix(edgeID, correlation.LegacyChildLaunchPrefix) {
						rule = correlation.LegacyChildLaunchRule
					}
				}
				if previous := result[event]; previous != nil {
					if previous.Rule != rule {
						rule = ""
					}
					result[event] = &NativeLaunchEvidence{Status: "ambiguous", Rule: rule}
					continue
				}
				v := &NativeLaunchEvidence{Status: "support_incomplete", Rule: rule}
				result[event] = v
				e := wanted[event]
				h := map[string]string{"Bash": "claude", "exec_command": "codex", "functions.exec_command": "codex"}[tool]
				if e.ID == "" || call == "" || root == "" || client == "" || child == "" || decl == "" || input == "" || session == "" || h == "" ||
					pid <= 0 || ppid != clientPID || clientPID <= 0 || cgroup == "" || cgroup != e.CgroupID || clientGroup != cgroup || e.ToolCallID != "" && e.ToolCallID != call {
					continue
				}
				r, c, ev := readLaunchIdentity(rpayload, pid, ppid), readLaunchIdentity(cpayload, clientPID, 0), readLaunchIdentity(e.Payload, e.PID, e.PPID)
				if r.instance == "" || r.parent == "" || c.instance != r.parent || c.host != r.host || ev.host != r.host || ev.boot != r.boot {
					continue
				}
				if sequence {
					// A partial export must not turn A && B into a single-command proof.
					f := readLaunchIdentity(firstPayload, firstPID, pid)
					end := readLaunchIdentity(exitPayload, firstPID, 0)
					if f.instance == "" || f.parent != r.instance || f.host != r.host || f.boot != r.boot || end.host != f.host || end.instance != f.instance {
						continue
					}
					if kind == correlation.LaunchChildEffect && ev.instance == f.instance {
						child, childPID, childPPID, childGroup, childPayload = first, firstPID, pid, cgroup, firstPayload
					}
				}
				if kind == correlation.LaunchChildEffect {
					ch := readLaunchIdentity(childPayload, childPID, childPPID)
					if h != "claude" || child == root || childPID == pid || childPID != e.PID || childPPID != pid || e.PPID != pid || childGroup != cgroup ||
						ch.host != r.host || ch.boot != r.boot || ch.instance == "" || ev.instance != ch.instance || ch.parent != r.instance || ev.parent != r.instance {
						continue
					}
				} else if e.PID != pid || ev.instance != r.instance {
					continue
				}
				*v = NativeLaunchEvidence{Status: "inferred", Rule: rule, Harness: h, Session: session, Call: call, Host: r.host, Boot: r.boot, Cgroup: cgroup,
					PID: pid, Instance: r.instance, Root: root, Client: client, Corroboration: child, Declaration: decl, Input: input}
				if kind == correlation.LaunchChildEffect {
					v.PerformingInstance = ev.instance
				}
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

const launchReadSQL = `SELECT substr(g.to_id,15),g.from_id,g.source_event_id,coalesce(c.id,''),coalesce(x.id,''),coalesce(o.hash,''),coalesce(m.hash,''),
	coalesce(a.session_id,''),coalesce(a.tool_name,''),coalesce(r.pid,0),coalesce(r.ppid,0),coalesce(r.cgroup_id,''),coalesce(r.payload,''),
	coalesce(c.pid,0),coalesce(c.cgroup_id,''),coalesce(c.payload,''),g.edge_type,coalesce(x.pid,0),coalesce(x.ppid,0),
	coalesce(x.cgroup_id,''),CASE WHEN g.edge_type='native_launch_child_effect' THEN coalesce(x.payload,'') ELSE '' END,g.id,
	coalesce(p.id LIKE '` + correlation.SequenceParentPrefix + `%',0),coalesce(f.id,''),coalesce(f.pid,0),coalesce(f.payload,''),coalesce(z.payload,'')
	FROM graph_edges g
	LEFT JOIN graph_edges p ON p.run_id=g.run_id AND p.edge_type='native_launch_parent' AND p.from_id='runtime_event/'||g.source_event_id AND p.id LIKE 'agent-native-launch-v1-%'
	LEFT JOIN graph_edges d ON d.run_id=g.run_id AND d.edge_type='native_launch_declaration' AND d.from_id=g.from_id AND d.source_event_id=g.source_event_id AND d.id LIKE 'agent-native-launch-v1-%'
	LEFT JOIN graph_edges i ON i.run_id=g.run_id AND i.edge_type='native_launch_input' AND i.from_id=d.to_id AND i.source_event_id=g.source_event_id AND i.id LIKE 'agent-native-launch-v1-%'
	LEFT JOIN events r ON r.run_id=g.run_id AND r.id=g.source_event_id AND r.source='agentprov_ebpf' AND r.event_type='execve'
	LEFT JOIN events c ON c.run_id=g.run_id AND c.id=substr(p.to_id,15) AND p.to_id='runtime_event/'||c.id AND c.source='agentprov_ebpf' AND c.event_type='execve'
	LEFT JOIN events x ON x.run_id=g.run_id AND x.id=p.source_event_id AND x.source='agentprov_ebpf' AND x.event_type='execve'
	LEFT JOIN graph_edges a1 ON p.id LIKE '` + correlation.SequenceParentPrefix + `%' AND a1.run_id=g.run_id AND a1.from_id=p.from_id AND a1.source_event_id=c.id
		AND a1.edge_type='native_shell_launch_proof' AND a1.id LIKE '` + correlation.ClaudeSequenceEdgePrefix + `proof-%'
	LEFT JOIN graph_edges a2 ON a2.run_id=g.run_id AND a2.from_id=a1.to_id AND a2.to_id='runtime_event/'||x.id
		AND a2.edge_type='native_shell_launch_proof' AND a2.id LIKE '` + correlation.ClaudeSequenceEdgePrefix + `proof-%'
	LEFT JOIN events f ON f.run_id=g.run_id AND f.id=substr(a1.to_id,15) AND f.source='agentprov_ebpf' AND f.event_type='execve' AND f.ppid=r.pid AND f.cgroup_id=r.cgroup_id
	LEFT JOIN events z ON z.run_id=g.run_id AND z.id=a2.source_event_id AND z.source='agentprov_ebpf' AND z.event_type='process_exit' AND z.pid=f.pid AND z.cgroup_id=f.cgroup_id
	LEFT JOIN provenance_objects o ON o.run_id=g.run_id AND o.hash=d.to_id AND o.object_type='agent_context'
	LEFT JOIN provenance_objects m ON m.run_id=g.run_id AND m.hash=i.to_id AND m.object_type='text_content'
	LEFT JOIN agent_context_entries a ON a.run_id=g.run_id AND a.object_hash=o.hash AND a.tool_call_id=g.from_id AND a.kind='tool_call'
	WHERE g.run_id=? AND ((g.edge_type='native_launch_effect' AND g.id LIKE 'agent-native-launch-v1-%')
	OR (g.edge_type='native_launch_child_effect' AND (g.id LIKE '` + correlation.NativeChildLaunchPrefix + `%' OR g.id LIKE '` + correlation.LegacyChildLaunchPrefix + `%'))) AND g.to_id IN `
