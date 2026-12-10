package hooksbridge

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
)

func TestNativeTerminalContinuationNeedsCompleteReadOnlyReceiptChain(t *testing.T) {
	for _, mode := range []string{"complete", "interrupted", "input", "stale handle", "reused handle", "missing chars", "overlap", "prior context", "different session", "repeated poll", "late after exit", "partial capture", "missing clock", "other kernel generation", "fake stdout"} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			db.SetMaxOpenConns(1)
			svc := agentcontext.Service{DB: db, Paths: paths}
			correlationTool(t, db, "orig", "python task.py", 1, 3)
			var b strings.Builder
			setSession := func() { b.WriteString("{\"type\":\"session_meta\",\"payload\":{\"id\":\"original\"}}\n") }
			setSession()
			put := func(sec int, id, name string, arg any, result bool) {
				p := map[string]any{"type": "function_call", "call_id": id, "name": name, "arguments": arg}
				if result {
					p = map[string]any{"type": "function_call_output", "call_id": id, "output": arg}
				}
				s, _ := json.Marshal(map[string]any{"type": "response_item", "timestamp": correlationTime(sec), "payload": p})
				b.Write(s)
				b.WriteByte('\n')
			}
			header := func(v string) string {
				return "Chunk ID: z91\nWall time: 0.01 seconds\n" + v + "\nOriginal token count: 0\nOutput:\n"
			}
			req := func(sec int, id string, a any) { put(sec, id, "write_stdin", a, false) }
			launch := func() {
				put(1, "orig", "exec_command", map[string]any{"cmd": "python task.py"}, false)
				put(3, "orig", "", header("Process running with session ID 789"), true)
			}
			launch()
			pollsec := 7
			if mode == "overlap" {
				pollsec = 2
			}
			a := map[string]any{"session_id": 789, "chars": ""}
			if mode == "input" {
				a["chars"] = "change"
			}
			if mode == "missing chars" {
				delete(a, "chars")
			}
			if mode == "stale handle" {
				a["session_id"] = 66
			}
			readSource := func(data string, after int64, partial bool) {
				p, err := agentcontext.Parse(context.Background(), strings.NewReader(data), agentcontext.ParseOptions{Harness: "codex", Binding: "explicit", AfterLine: after})
				if err != nil {
					t.Fatal(err)
				}
				if partial {
					p.Coverage.Status = agentcontext.Partial
				}
				if _, err := svc.Save(context.Background(), "run", p.Source, p.Records, p.Coverage); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "different session" {
				readSource(b.String(), 0, false)
				b.Reset()
				b.WriteString("{\"type\":\"session_meta\",\"payload\":{\"id\":\"different\"}}\n")
			}
			req(pollsec, "poll", a)
			if mode == "repeated poll" {
				req(pollsec, "poll", a)
			}
			returnText := header("Process exited with code 1")
			if mode == "fake stdout" {
				returnText = "program printed:\n" + returnText
			}
			if mode != "interrupted" {
				put(9, "poll", "", returnText, true)
			}
			if mode == "reused handle" {
				put(10, "again", "exec_command", map[string]any{"cmd": "true"}, false)
				put(11, "again", "", header("Process running with session ID 789"), true)
			}
			if mode == "late after exit" {
				req(10, "poll2", a)
				put(11, "poll2", "", header("Process exited with code 0"), true)
			}
			input := b.String()
			if mode == "missing clock" {
				input = strings.ReplaceAll(input, correlationTime(7), "")
			}
			var prior int64
			if mode == "prior context" {
				prior = 3
			}
			readSource(input, prior, mode == "partial capture")
			putGenerationFixture(t, db, generationFixture{id: "root", kind: "execve", program: "shell", sec: 2, tick: 503})
			birth := uint64(500)
			if mode == "other kernel generation" {
				birth = 501
			}
			putGenerationFixture(t, db, generationFixture{id: "continued", kind: "file_rename", sec: 6, tick: 560, birth: birth})
			putGenerationFixture(t, db, generationFixture{id: "past-end", kind: "network_connect", sec: 10, tick: 700, birth: birth})
			if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
				t.Fatal(err)
			}
			edges := correlationLinks(t, db)
			if mode == "complete" {
				if edges["continued"] != "orig" {
					t.Fatalf("polling lost original caller: %v", edges)
				}
				var n int
				if err := db.QueryRow("SELECT count(*) FROM graph_edges g JOIN provenance_objects o ON o.hash=g.to_id AND o.run_id=g.run_id WHERE g.edge_type='native_terminal_receipt' AND g.from_id='orig' AND g.source_event_id='root'").Scan(&n); err != nil || n != 4 {
					t.Fatalf("incomplete receipt evidence: %d, %v", n, err)
				}
			} else if edges["continued"] != "" {
				t.Fatalf("unsupported continuation %v", edges)
			}
			if edges["past-end"] != "" {
				t.Fatal("kept attribution after terminal exit")
			}
		})
	}
}
