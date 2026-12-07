package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

type physicalLaunch struct {
	call                        correlationCall
	root, client, corroboration *correlationEvent
	decl                        launchDeclaration
}

func nativeClient(e *correlationEvent, name string) bool {
	return e != nil && e.typ == "execve" && e.image != nil && !e.image.script() && path.IsAbs(e.image.path) &&
		path.Base(e.image.path) == name && path.Base(e.image.argv[0]) == name
}

type launchEdge struct{ kind, from, to, source string }

func (e launchEdge) persist(stmt *sql.Stmt, run, now string) error {
	hash := sha256.Sum256([]byte(strings.Join([]string{run, e.kind, e.from, e.to, e.source}, "\x00")))
	prefix := correlation.NativeLaunchPrefix
	if e.kind == correlation.LaunchChildEffect {
		prefix = correlation.NativeChildLaunchPrefix
	}
	_, err := stmt.Exec(prefix+hex.EncodeToString(hash[:]), run, e.from, e.to, e.kind, e.source, now)
	return err
}

func physicalEffect(e *correlationEvent) bool {
	switch e.typ {
	case "execve", "file_open", "file_write", "file_unlink", "file_rename", "secret_path", "metadata_ip", "private_cidr", "network_connect", "dns_query":
		return true
	case "syscall_result":
		return e.result
	}
	return false
}

// Only the original declared operation and a direct native-client child can
// identify a launch. A plain shell name, time window, or single candidate cannot.
func physicalLaunchEdges(tx *sql.Tx, run string, calls []correlationCall, events []correlationEvent, links []correlationLink, proofs []shellProof, supplement func() ([]correlationEvent, error), report *CorrelationReport) ([]launchEdge, error) {
	if !report.InputComplete || report.UnclockedCalls != 0 || len(calls) == 0 || len(links) == 0 {
		return nil, nil
	}
	hasClient := false
	for i := range events {
		if nativeClient(&events[i], "codex") || nativeClient(&events[i], "claude") {
			hasClient = true
			break
		}
	}
	if !hasClient {
		return nil, nil
	}
	byCall := map[string]correlationCall{}
	for _, c := range calls {
		byCall[c.id] = c
	}
	byID := map[string]*correlationEvent{}
	byGen := map[nativeGenerationKey][]*correlationEvent{}
	bounds := map[processScope][]*correlationEvent{}
	blocked := map[nativeGenerationKey]bool{}
	seenScope := map[nativeGenerationKey]processScope{}
	clientCount := map[processScope]map[processScope]bool{}
	children := map[processScope][]*correlationEvent{}
	graphOwner := map[string]string{}
	for _, l := range links {
		graphOwner[l.event] = l.call
	}
	extra, err := supplement()
	if err != nil || !report.InputComplete {
		return nil, err
	}
	for _, group := range [][]correlationEvent{events, extra} {
		for i := range group {
			e := &group[i]
			if byID[e.id] != nil || e.scope.source != "agentprov_ebpf" || e.scope.instance == "" {
				continue
			}
			byID[e.id] = e
			k := generationKey(e.scope)
			if old, ok := seenScope[k]; ok && old != e.scope {
				blocked[k] = true
			}
			seenScope[k] = e.scope
			byGen[k] = append(byGen[k], e)
			if e.oneShot && e.image != nil && correlation.RelatedProcessLifetime(e.parentInstance, e.scope.instance) {
				s := e.scope
				s.pid = e.ppid
				s.instance = e.parentInstance
				children[s] = append(children[s], e)
			}
			if e.typ == "execve" || e.typ == "process_exit" {
				bounds[e.scope] = append(bounds[e.scope], e)
				if e.nativeTick == 0 || e.ambiguousExec {
					blocked[k] = true
				}
			}
			if nativeClient(e, "codex") || nativeClient(e, "claude") {
				s := captureScope(e.scope)
				if clientCount[s] == nil {
					clientCount[s] = map[processScope]bool{}
				}
				clientCount[s][e.scope] = true
			}
		}
	}
	for s, b := range bounds {
		sort.Slice(b, func(i, j int) bool { return b[i].nativeTick < b[j].nativeTick })
		for i := 1; i < len(b); i++ {
			if b[i].nativeTick == b[i-1].nativeTick {
				blocked[generationKey(s)] = true
			}
		}
	}
	parent := func(root *correlationEvent) *correlationEvent {
		if root.ppid <= 0 || root.ppid == root.scope.pid || !correlation.RelatedProcessLifetime(root.parentInstance, root.scope.instance) {
			return nil
		}
		s := root.scope
		s.pid = root.ppid
		s.instance = root.parentInstance
		if blocked[generationKey(s)] {
			return nil
		}
		b := bounds[s]
		i := sort.Search(len(b), func(i int) bool { return b[i].nativeTick >= root.nativeTick })
		if i == 0 || i < len(b) && b[i].nativeTick == root.nativeTick || b[i-1].typ != "execve" {
			return nil
		}
		return b[i-1]
	}
	claude := map[string]shellProof{}
	for _, p := range proofs {
		claude[p.shell] = p
	}
	cache := map[string]launchDeclaration{}
	roots := map[string][]physicalLaunch{}
	var budget int64 = maxCorrelationBytes
	comparisons := 0
	for _, root := range byID {
		if !root.oneShot || root.image == nil || root.nativeTick == 0 || blocked[generationKey(root.scope)] {
			continue
		}
		client := parent(root)
		if client == nil || len(clientCount[captureScope(root.scope)]) != 1 {
			continue
		}
		name := "codex"
		corroboration := root
		owner := graphOwner[root.id]
		if owner == "" {
			owner = root.assignedCall
		}
		if nativeClient(client, "claude") {
			name = "claude"
			p, ok := claude[root.id]
			if !ok || p.client != client.id {
				continue
			}
			corroboration = byID[p.child]
			if corroboration == nil {
				continue
			}
			childOwner := graphOwner[p.child]
			if childOwner == "" {
				childOwner = corroboration.assignedCall
			}
			if owner != "" && owner != childOwner {
				continue
			}
			owner = childOwner
		} else if !nativeClient(client, "codex") {
			continue
		}
		c, ok := byCall[owner]
		if !ok || root.birthLower.Before(c.start) || root.at.After(c.end) {
			continue
		}
		d, cached := cache[owner]
		if !cached {
			d, err = nativeDeclaration(tx, run, owner, &budget)
			if err != nil {
				return nil, err
			}
			if budget < 0 {
				report.Issues = append(report.Issues, "native_launch_input_limit")
				return nil, nil
			}
			cache[owner] = d
		}
		if d.harness != name || d.command != c.command || d.at.After(root.at) {
			continue
		}
		if name == "codex" && !(root.image.complete && len(root.image.argv) == 3 && root.image.argv[2] == d.command) {
			// A truncated wrapper is not a command match. A subsequent exec in
			// that very generation can corroborate a simple literal command.
			if root.image.complete || !strings.HasPrefix(d.command, root.image.argv[2]) {
				continue
			}
			words := launchWords(d.command)
			if len(words) == 0 {
				continue
			}
			corroboration = nil
			for _, e := range bounds[root.scope] {
				if e.nativeTick <= root.nativeTick {
					continue
				}
				if e.typ == "execve" && e.image.matches(words) && !e.at.After(c.end) {
					corroboration = e
				}
				break
			}
			if corroboration == nil {
				continue
			}
		}
		conflict := false
		for _, other := range calls {
			comparisons++
			if comparisons > maxCorrelationComparisons {
				report.Issues = append(report.Issues, "native_launch_comparison_limit")
				return nil, nil
			}
			// The v3/v4 proof checked every overlap against the same immutable
			// call list, shell, child and original transcript in this transaction.
			if other.id != owner && !other.start.After(corroboration.at) && !other.end.Before(root.at) &&
				!(name == "claude" && (claude[root.id].prefix == correlation.ClaudeParallelEdgePrefix || claude[root.id].prefix == correlation.ClaudeSearchEdgePrefix)) {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		roots[owner] = append(roots[owner], physicalLaunch{c, root, client, corroboration, d})
	}
	var out []launchEdge
	var launchCount, effectCount int
	starts := make([]time.Time, 0, len(calls))
	for _, c := range calls {
		starts = append(starts, c.start)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
	for call, list := range roots {
		if len(list) != 1 {
			continue
		}
		a := list[0]
		k := generationKey(a.root.scope)
		conflict := false
		for _, s := range children[a.client.scope] {
			comparisons++
			if comparisons > maxCorrelationComparisons {
				report.Issues = append(report.Issues, "native_launch_comparison_limit")
				return nil, nil
			}
			if s.id == a.root.id || s.at.Before(a.call.start) || s.at.After(a.call.end) {
				continue
			}
			cmd := s.image.argv[2]
			if cmd == a.root.image.argv[2] || a.decl.harness == "codex" && (cmd == a.decl.command || !s.image.complete && strings.HasPrefix(a.decl.command, cmd)) {
				conflict = true
				break
			}
		}
		for _, e := range byGen[k] {
			if (e.assignedCall != "" && e.assignedCall != call) || (graphOwner[e.id] != "" && graphOwner[e.id] != call) {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		// Only follow an image replacement when the new program's complete
		// arguments independently match this literal command.
		stop := uint64(0)
		words := launchWords(a.decl.command)
		replaced := false
		for _, e := range bounds[a.root.scope] {
			if e.nativeTick <= a.root.nativeTick {
				continue
			}
			if !replaced && e.typ == "execve" && e.image.matches(words) {
				replaced = true
				continue
			}
			stop = e.nativeTick
			break
		}
		before := len(out)
		for _, e := range byGen[k] {
			if e.nativeTick < a.root.nativeTick || stop != 0 && e.nativeTick >= stop || e.at.Before(a.root.at) || e.at.After(a.call.end) ||
				e.nativeTick == a.root.nativeTick && e.id != a.root.id || !physicalEffect(e) {
				continue
			}
			// Supplemental rows also include pre-assigned records outside the
			// physical-effect vocabulary (for example model or session metadata).
			out = append(out, launchEdge{correlation.LaunchEffect, call, "runtime_event/" + e.id, a.root.id})
		}
		if before == len(out) {
			continue
		}
		child := a.corroboration
		// Both timestamps are checked against process lifetimes on the same
		// boot. The coarse realtime uncertainty applies only at app boundaries.
		if a.decl.harness == "claude" && child != a.root && child.ppid == a.root.scope.pid && child.parentInstance == a.root.scope.instance &&
			!blocked[generationKey(child.scope)] && child.nativeBirth > a.root.nativeTick && child.image.matchesClaudeChild(launchWords(a.decl.command)) {
			// The very exec that corroborated this declaration is a child of
			// the shell, not an arbitrary descendant sharing its time window.
			out = appendChildEffects(out, a, bounds, byGen[generationKey(child.scope)], graphOwner, starts)
		}
		out = append(out, launchEdge{correlation.LaunchParent, "runtime_event/" + a.root.id, "runtime_event/" + a.client.id, a.corroboration.id},
			launchEdge{correlation.LaunchDeclaration, call, a.decl.ref, a.root.id},
			launchEdge{correlation.LaunchInput, a.decl.ref, a.decl.body, a.root.id})
		launchCount++
		effectCount += len(out) - before - 3
	}
	report.PhysicalLaunches += launchCount
	report.PhysicalEffects += effectCount
	return out, nil
}

func appendChildEffects(out []launchEdge, a physicalLaunch, bounds map[processScope][]*correlationEvent, events []*correlationEvent, owners map[string]string, starts []time.Time) []launchEdge {
	child := a.corroboration
	cb := bounds[child.scope]
	if len(cb) == 0 || cb[0].id != child.id {
		return out
	}
	for _, e := range events {
		if (e.assignedCall != "" && e.assignedCall != a.call.id) || (owners[e.id] != "" && owners[e.id] != a.call.id) {
			return out
		}
	}
	var stop uint64
	if len(cb) > 1 {
		stop = cb[1].nativeTick
	}
	for _, e := range bounds[a.root.scope] {
		if e.nativeTick > a.root.nativeTick {
			if stop == 0 || e.nativeTick < stop {
				stop = e.nativeTick
			}
			break
		}
	}
	next := sort.Search(len(starts), func(i int) bool { return starts[i].After(child.at) })
	for _, e := range events {
		if !physicalEffect(e) || e.scope != child.scope || e.ppid != a.root.scope.pid || e.parentInstance != a.root.scope.instance ||
			e.nativeTick < child.nativeTick || e.nativeTick == child.nativeTick && e.id != child.id || stop != 0 && e.nativeTick >= stop ||
			e.at.Before(child.at) || e.at.After(a.call.end) || next < len(starts) && !e.at.Before(starts[next]) {
			continue
		}
		if e.id != child.id && (e.typ == "syscall_result" && e.syscallStart == 0 ||
			e.syscallStart != 0 && (e.syscallStart < child.nativeTick || e.syscallStart > e.nativeTick)) {
			continue
		}
		out = append(out, launchEdge{correlation.LaunchChildEffect, a.call.id, "runtime_event/" + e.id, a.root.id})
	}
	return out
}
