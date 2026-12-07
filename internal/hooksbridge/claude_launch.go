package hooksbridge

import (
	"database/sql"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/execproof"
)

type nativeImage struct {
	path                 string
	argv                 []string
	complete             bool
	instance, commitment string
}

func readNativeImage(raw map[string]any, argv []any) *nativeImage {
	program := strArg(raw, "path")
	if program == "" || len(argv) == 0 {
		return nil
	}
	trunc, marked := raw["argv_truncated"].(bool)
	image := &nativeImage{path: program, argv: make([]string, len(argv)), complete: marked && !trunc}
	for i, v := range argv {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		image.argv[i] = s
	}
	if v, has := raw["argv_commitment"]; has {
		image.commitment, _ = v.(string)
		image.instance, _ = raw["process_instance_id"].(string)
		if !trunc || raw["command"] != strings.Join(image.argv, " ") ||
			!execproof.ValidEntry(image.commitment, program, image.argv, raw["argv_entry_incomplete"] == true, raw["exec_arguments_source"]) {
			return nil
		}
	}
	return image
}

func (i *nativeImage) script() bool {
	return i != nil && execproof.IsScript(i.commitment)
}

// Only whole literal shell words are reversible to an argument vector. Do not
// interpret substitutions, redirections, globbing, joined quotes or operators.
var launchWord = regexp.MustCompile("^(?:[a-zA-Z0-9_/@%+:,.=~-]+|'[^'\\x00\\r\\n]*'|\"[^\"$\\x60\\\\\\x00\\r\\n]*\")")

func literalWords(cmd string) []string {
	var words []string
	for s := strings.Trim(cmd, " \t"); len(s) > 0; {
		q := launchWord.FindString(s)
		if q == "" {
			return nil
		}
		s = s[len(q):]
		if len(s) > 0 && s[0] != ' ' && s[0] != '\t' {
			return nil
		}
		s = strings.TrimLeft(s, " \t")
		if q[0] == '\'' || q[0] == '"' {
			q = q[1 : len(q)-1]
		}
		if strings.HasPrefix(q, "~") {
			return nil
		}
		words = append(words, q)
	}
	if len(words) == 0 || words[0] == "" || strings.Contains(words[0], "=") || strings.HasPrefix(words[0], "-") {
		return nil
	}
	return words
}

func launchWords(cmd string) []string {
	words := literalWords(cmd)
	if len(words) == 0 {
		return nil
	}
	switch path.Base(words[0]) {
	case "sh", "dash", "bash", "zsh":
		return nil
	}
	return words
}

func possibleSearchHelper(words []string) bool {
	if len(words) < 2 {
		return true
	}
	switch path.Base(words[0]) {
	case "rg", "ripgrep", "grep", "egrep", "fgrep", "find", "fd", "glob", "ag":
		return true
	case "git":
		return strings.HasPrefix(words[1], "-") || words[1] == "grep" || words[1] == "ls-files"
	}
	return false
}

func (i *nativeImage) matches(words []string) bool {
	if i == nil || !i.complete || len(words) == 0 || !slices.Equal(i.argv[1:], words[1:]) {
		return false
	}
	if strings.Contains(words[0], "/") {
		return i.path == words[0] && i.argv[0] == words[0]
	}
	return path.Base(i.path) == words[0] && path.Base(i.argv[0]) == words[0]
}

func (e correlationEvent) matchesCommand(cmd string, literals map[string][]string) bool {
	i := e.image
	if i != nil && i.complete {
		// Only argv[2] is the shell script. Later slots supply $0, $1, ...
		if e.oneShot && len(i.argv) == 3 && i.argv[2] == cmd {
			return true
		}
		words, parsed := literals[cmd]
		if !parsed {
			words = literalWords(cmd)
			literals[cmd] = words
		}
		// Direct attribution lacks the parent evidence that permits basename aliases.
		return i.matches(words) && i.argv[0] == words[0] && e.command == strings.Join(i.argv, " ")
	}
	if i.script() {
		return i.matchesClaudeChild(launchWords(cmd))
	}
	// Keep legacy text and prefix matching, subject to any installed commitment.
	if !commandMatches(e.command, cmd, e.truncated) {
		return false
	}
	if i == nil || i.commitment == "" {
		return true
	}
	if e.oneShot && len(i.argv) == 3 {
		return execproof.Matches(i.instance, i.argv, []string{i.argv[0], i.argv[1], cmd}, i.commitment)
	}
	return i.matchesClaudeChild(launchWords(cmd))
}

func (i *nativeImage) matchesClaudeChild(words []string) bool {
	if i == nil || len(words) == 0 {
		return false
	}
	if i.complete {
		return i.matches(words)
	}
	if strings.Contains(words[0], "/") && i.path != words[0] || path.Base(i.path) != path.Base(words[0]) {
		return false
	}
	if execproof.IsScript(i.commitment) {
		return execproof.MatchesScript(i.instance, i.path, i.argv, words, i.commitment)
	}
	return execproof.Matches(i.instance, i.argv, words, i.commitment)
}

type shellProof struct {
	client, shell, child, call, prefix string
	childUntil                         time.Time
	first, exit                        string
}
type shellAnchor struct {
	call                 correlationCall
	client, shell, child *correlationEvent
	overlapProof         string
	childUntil           time.Time
	step                 int // 0: one command, 1 and 2: literal AND list
}

func (a shellAnchor) prefix() string {
	if a.step != 0 {
		return correlation.ClaudeSequenceEdgePrefix
	}
	if a.overlapProof != "" {
		return a.overlapProof
	}
	if a.child.image.complete {
		return correlation.ClaudeShellEdgePrefix
	}
	if execproof.IsInstalledScript(a.child.image.commitment) {
		return correlation.ClaudeInstalledEdgePrefix
	}
	if a.child.image.script() {
		return correlation.ClaudeScriptEdgePrefix
	}
	return correlation.ClaudeCommittedEdgePrefix
}

// A tool name alone is not a Bash declaration. Require its saved source
// harness and a single session; merged or reused native ids stay unresolved.
func claudeBashIDs(tx *sql.Tx, run string) (map[string]bool, error) {
	rows, err := tx.Query("SELECT e.tool_call_id FROM agent_context_entries e "+
		"LEFT JOIN (SELECT DISTINCT source_id,harness FROM agent_context_reports WHERE run_id=?) r ON r.source_id=e.source_id "+
		"WHERE e.run_id=? AND e.kind='tool_call' AND e.tool_call_id!='' GROUP BY e.tool_call_id "+
		"HAVING count(DISTINCT e.session_id)=1 AND min(CASE WHEN e.session_id!='' AND r.harness='claude' AND e.tool_name='Bash' THEN 1 ELSE 0 END)=1 LIMIT ?", run, run, maxCorrelationCalls+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func generationKey(s processScope) nativeGenerationKey {
	return nativeGenerationKey{s.origin, s.instance}
}
func captureScope(s processScope) processScope { s.pid = 0; s.instance = ""; return s }

func claudeLaunchLinks(tx *sql.Tx, run string, calls []correlationCall, events []correlationEvent, known []correlationLink, supplement func() ([]correlationEvent, error), report *CorrelationReport) ([]correlationLink, []shellProof, error) {
	if len(calls) == 0 || !report.InputComplete || report.UnclockedCalls > 0 {
		return nil, nil, nil
	}
	clients := map[processScope]map[processScope]bool{}
	boundaries := map[processScope][]*correlationEvent{}
	for n := range events {
		e := &events[n]
		if e.scope.source != "agentprov_ebpf" || e.scope.instance == "" {
			continue
		}
		if e.typ == "execve" || e.typ == "process_exit" {
			boundaries[e.scope] = append(boundaries[e.scope], e)
		}
		if nativeClient(e, "claude") {
			s := captureScope(e.scope)
			if clients[s] == nil {
				clients[s] = map[processScope]bool{}
			}
			clients[s][e.scope] = true
		}
	}
	if len(clients) == 0 {
		return nil, nil, nil
	}
	ids, err := claudeBashIDs(tx, run)
	if err != nil {
		return nil, nil, err
	}
	if len(ids) > maxCorrelationCalls {
		report.InputComplete = false
		report.Issues = append(report.Issues, "claude_launch_input_limit")
		return nil, nil, nil
	}
	type spec struct {
		call  correlationCall
		words []string
		step  int
	}
	byProgram := map[string][]spec{}
	for _, c := range calls {
		if !ids[c.id] {
			continue
		}
		v := launchWords(c.command)
		if len(v) > 0 {
			key := path.Base(v[0])
			byProgram[key] = append(byProgram[key], spec{c, v, 0})
			continue
		}
		// An AND list needs both literal commands. Splitting inside quotes
		// leaves an unmatched quote, which launchWords rejects.
		if left, right, ok := strings.Cut(c.command, "&&"); ok {
			first, second := launchWords(left), launchWords(right)
			if len(first) > 0 && len(second) > 0 && !slices.Equal(first, second) {
				for i, words := range [][]string{first, second} {
					key := path.Base(words[0])
					byProgram[key] = append(byProgram[key], spec{c, words, i + 1})
				}
			}
		}
	}
	if len(byProgram) == 0 {
		return nil, nil, nil
	}
	dispatches := slices.SortedStableFunc(slices.Values(calls), func(a, b correlationCall) int {
		return a.start.Compare(b.start)
	})
	extra, err := supplement()
	if err != nil || !report.InputComplete {
		return nil, nil, err
	}
	skipped := map[nativeGenerationKey]bool{}
	location := map[nativeGenerationKey]processScope{}
	owners := map[nativeGenerationKey]string{}
	linked := map[string]string{}
	for _, l := range known {
		linked[l.event] = l.call
	}
	for _, rows := range [][]correlationEvent{events, extra} {
		for _, e := range rows {
			if e.scope.source != "agentprov_ebpf" || e.scope.instance == "" {
				continue
			}
			k := generationKey(e.scope)
			if s, ok := location[k]; ok && s != e.scope {
				skipped[k] = true
			}
			location[k] = e.scope
			if (e.typ == "execve" || e.typ == "process_exit") && (e.ambiguousExec || e.nativeTick == 0) {
				skipped[k] = true
			}
			for _, owner := range []string{linked[e.id], e.assignedCall} {
				if owner == "" {
					continue
				}
				if s := owners[k]; s != "" && s != owner {
					skipped[k] = true
				}
				owners[k] = owner
			}
		}
	}
	for _, b := range boundaries {
		sort.Slice(b, func(i, j int) bool { return b[i].nativeTick < b[j].nativeTick })
	}
	// A numeric parent pid can be reused. Resolve the exact image still in
	// effect at the child's exec using kernel birth identity and monotonic time.
	before := func(s processScope, tick uint64) *correlationEvent {
		if skipped[generationKey(s)] {
			return nil
		}
		b := boundaries[s]
		i := sort.Search(len(b), func(i int) bool { return b[i].nativeTick >= tick })
		if i == 0 || i < len(b) && b[i].nativeTick == tick {
			return nil
		}
		e := b[i-1]
		if e.typ != "execve" || i >= 2 && b[i-2].nativeTick == e.nativeTick {
			return nil
		}
		return e
	}
	parent := func(e *correlationEvent) *correlationEvent {
		if e.ppid <= 0 || e.ppid == e.scope.pid || !correlation.RelatedProcessLifetime(e.parentInstance, e.scope.instance) {
			return nil
		}
		s := e.scope
		s.pid = e.ppid
		s.instance = e.parentInstance
		return before(s, e.nativeTick)
	}
	occupied := func(s processScope, id string) bool {
		k := generationKey(s)
		return skipped[k] || owners[k] != "" && owners[k] != id
	}
	counts := map[string]int{}
	anchors := map[processScope][]shellAnchor{}
	// A display string such as "read x" can itself be a shell command.
	// Use the retained tool inputs and an independently matched literal argv.
	declarations := map[string]launchDeclaration{}
	budget := int64(maxCorrelationBytes)
	input := func(id string) (launchDeclaration, error) {
		if d, ok := declarations[id]; ok {
			return d, nil
		}
		d, err := retainedNativeInput(tx, run, id, &budget)
		declarations[id] = d
		return d, err
	}
	comparisons := 0
	for n := range events {
		e := &events[n]
		if e.image == nil || (!e.image.complete && e.image.commitment == "") || len(clients[captureScope(e.scope)]) != 1 {
			continue
		}
		for _, sp := range byProgram[path.Base(e.image.path)] {
			comparisons++
			if comparisons > maxCorrelationComparisons {
				break
			}
			c := sp.call
			if e.at.Before(c.start) || e.at.After(c.end) || !e.image.matchesClaudeChild(sp.words) {
				continue
			}
			counts[c.id]++
			if occupied(e.scope, c.id) || e.nativeTick == 0 {
				continue
			}
			shell := parent(e)
			if shell == nil || !shell.oneShot || e.nativeBirth <= shell.nativeTick || shell.birthLower.Before(c.start) || shell.at.After(e.at) || occupied(shell.scope, c.id) {
				continue
			}
			client := parent(shell)
			if !nativeClient(client, "claude") || shell.nativeBirth <= client.nativeTick {
				continue
			}
			busy, overlapProof := false, ""
			var childUntil time.Time
			for _, other := range dispatches {
				if other.start.After(c.end) {
					break
				}
				comparisons++
				if comparisons > maxCorrelationComparisons {
					busy = true
					break
				}
				if other.id == c.id || other.end.Before(shell.at) {
					continue
				}
				// A competing dispatch before exec invalidates the launch. A later
				// one only cuts off subsequent effects of this particular child.
				later := other.start.After(e.at)
				limit := e.at
				if later {
					limit = other.start
				}
				search := other.command == "Grep" || other.command == "Glob"
				if sp.step == 0 && e.image.complete && linked[e.id] == c.id && other.command != c.command && (search || strings.HasPrefix(other.command, "read ")) {
					b, err := input(c.id)
					if err != nil {
						return nil, nil, err
					}
					o, err := input(other.id)
					if err != nil {
						return nil, nil, err
					}
					if budget < 0 {
						report.Issues = append(report.Issues, "claude_launch_input_limit")
						return nil, nil, nil
					}
					// A later search in the same session cannot launch an existing
					// child. It contributes no evidence to the original launch.
					if b.tool == "Bash" && b.harness == "claude" && o.harness == "claude" && b.session == o.session && (later || b.source == o.source) &&
						b.command == c.command && o.command == other.command && !b.at.After(shell.at) && !o.at.After(limit) {
						if search && o.tool == other.command && !possibleSearchHelper(sp.words) {
							if !later {
								overlapProof = correlation.ClaudeSearchEdgePrefix
							}
							continue
						}
						if o.tool == "Read" {
							if !later && overlapProof == "" {
								overlapProof = correlation.ClaudeParallelEdgePrefix
							}
							continue
						}
					}
				}
				if later {
					childUntil = other.start
				} else {
					busy = true
				}
				break
			}
			if !busy {
				anchors[shell.scope] = append(anchors[shell.scope], shellAnchor{c, client, shell, e, overlapProof, childUntil, sp.step})
			}
		}
		if comparisons > maxCorrelationComparisons {
			report.InputComplete = false
			report.Issues = append(report.Issues, "claude_launch_comparison_limit")
			return nil, nil, nil
		}
	}
	var out []correlationLink
	var proofs []shellProof
	valid := map[processScope]shellAnchor{}
	for s, aa := range anchors {
		a := aa[0]
		if counts[a.call.id] != len(aa) {
			continue
		}
		var first, exit string
		if a.step != 0 {
			if len(aa) != 2 {
				continue
			}
			left, right := aa[0], aa[1]
			if left.step == 2 {
				left, right = right, left
			}
			// The first process must finish successfully before the second
			// is born. Ordering two exec timestamps alone would admit pipes.
			b := boundaries[left.child.scope]
			next := boundaries[right.child.scope]
			if left.step != 1 || right.step != 2 || left.call.id != right.call.id || left.shell.id != right.shell.id ||
				next[0] != right.child || len(next) > 1 && next[1].nativeTick == right.child.nativeTick ||
				len(b) != 2 || b[0] != left.child || !b[1].exitOK || b[0].nativeTick >= b[1].nativeTick || b[1].nativeTick >= right.child.nativeBirth {
				continue
			}
			d, err := input(a.call.id)
			if err != nil {
				return nil, nil, err
			}
			if d.tool != "Bash" || d.command != a.call.command || d.at.After(a.shell.at) {
				continue
			}
			a, first, exit = right, left.child.id, b[1].id
		} else if len(aa) != 1 {
			continue
		}
		valid[s] = a
		for _, member := range aa {
			if linked[member.child.id] == "" && member.child.assignedCall == "" {
				out = append(out, correlationLink{a.call.id, member.child.id, a.child.id, a.prefix()})
				report.MatchedExecs++
			}
		}
		proofs = append(proofs, shellProof{a.client.id, a.shell.id, a.child.id, a.call.id, a.prefix(), a.childUntil, first, exit})
	}
	for i, rows := range [][]correlationEvent{events, extra} {
		for n := range rows {
			e := &rows[n]
			a, ok := valid[e.scope]
			if !ok || e.assignedCall != "" || linked[e.id] != "" || e.typ == "process_exit" || i == 1 && !e.result ||
				e.nativeTick < a.shell.nativeTick || e.at.Before(a.shell.at) || e.at.After(a.call.end) {
				continue
			}
			if e.id != a.shell.id && (e.typ == "execve" || before(e.scope, e.nativeTick) != a.shell) {
				continue
			}
			out = append(out, correlationLink{a.call.id, e.id, a.child.id, a.prefix()})
			if e.typ == "execve" {
				report.MatchedExecs++
			}
		}
	}
	return out, proofs, nil
}
