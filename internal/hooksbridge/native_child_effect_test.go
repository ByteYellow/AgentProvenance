package hooksbridge

import (
	"testing"

	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestNativeLaunchCorroboratedChild(t *testing.T) {
	for _, mode := range []string{"file", "network", "same millisecond", "born before shell image", "wrong birth", "reparented", "other host", "other cgroup", "reexec", "exit", "root reexec", "another dispatch", "late", "foreign owner", "ambiguous launch", "cross-image syscall", "missing entry"} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			const cmd = "cat /work/note.txt"
			correlationTool(t, db, "call", cmd, 1, 12)
			saveLaunchDeclaration(t, db, paths, "claude", "session", "call", cmd, 1)
			addLaunchImage(t, db, "client", "execve", "/bin/claude", []string{"claude"}, 98, 1, 0, 300, 0, 400, false)
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", []string{"bash", "-c", "source a-snapshot; evaluat"}, 100, 98, 3, 500, 300, 510, true)
			sec, birth := 4, uint64(520)
			if mode == "same millisecond" {
				sec = 3
			}
			if mode == "born before shell image" {
				birth = 505
			}
			addLaunchImage(t, db, "child", "execve", "/usr/bin/cat", []string{"cat", "/work/note.txt"}, 101, 100, sec, birth, 500, 530, false)
			e := generationFixture{id: "effect", kind: "syscall_result", sec: 7, pid: 101, birth: birth, tick: 580,
				fields: map[string]any{"parent_process_instance_id": generationBoot + ":100:500", "syscall_start_ns": 570}}
			ppid := 100
			switch mode {
			case "network":
				e.kind = "network_connect"
			case "wrong birth":
				e.birth++
			case "reparented":
				ppid = 102
				e.fields["parent_process_instance_id"] = generationBoot + ":102:500"
			case "other host":
				e.fields["host_id"] = "host-b"
			case "other cgroup":
				e.group = "different"
			case "reexec":
				addLaunchImage(t, db, "new-image", "execve", "/bin/worker", []string{"worker"}, 101, 100, 5, 520, 500, 550, false)
			case "exit":
				putGenerationFixture(t, db, generationFixture{id: "exit", kind: "process_exit", pid: 101, sec: 6, birth: 520, tick: 560})
			case "root reexec":
				addLaunchImage(t, db, "new-root", "execve", "/bin/sh", []string{"sh"}, 100, 98, 5, 500, 300, 550, false)
			case "another dispatch":
				correlationTool(t, db, "other", "ls /work", 6, 11)
			case "late":
				e.sec = 13
			case "foreign owner":
				e.owner = "some-other-call"
			case "ambiguous launch":
				correlationTool(t, db, "other", cmd, 2, 10)
			case "cross-image syscall":
				e.fields["syscall_start_ns"] = 525
			case "missing entry":
				delete(e.fields, "syscall_start_ns")
			}
			putGenerationFixture(t, db, e)
			if _, err := db.Exec("UPDATE events SET ppid=? WHERE id='effect'", ppid); err != nil {
				t.Fatal(err)
			}
			lookup := func() *telemetry.NativeLaunchEvidence {
				t.Helper()
				r, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run", EventID: e.id})
				if err != nil || len(r.Items) != 1 {
					t.Fatalf("event lookup: %v (%d items)", err, len(r.Items))
				}
				return r.Items[0].NativeLaunch
			}
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				v := lookup()
				if mode != "file" && mode != "network" && mode != "same millisecond" {
					if v != nil {
						t.Fatalf("unwarranted physical launch: %+v", v)
					}
				} else if v == nil || v.Status != "inferred" || v.Rule != "agentprov.native_shell_child_image/v2" ||
					v.Root != "shell" || v.PID != 100 || v.Client != "client" || v.Corroboration != "child" || v.Call != "call" || v.Session != "session" ||
					v.PerformingInstance != generationBoot+":101:520" {
					t.Fatalf("expected the exact child to identify its shell launch, got %+v", v)
				}
			}
			if mode == "file" {
				if _, err := db.Exec("UPDATE graph_edges SET id=REPLACE(id,'agent-native-child-launch-v2-','agent-native-child-launch-v1-') WHERE edge_type='native_launch_child_effect'"); err != nil {
					t.Fatal(err)
				}
				if v := lookup(); v == nil || v.Rule != "agentprov.native_shell_child_image/v1" || v.Status != "inferred" {
					t.Fatalf("legacy rule changed: %+v", v)
				}
				if _, err := db.Exec("DELETE FROM events WHERE run_id='run' AND id='child'"); err != nil {
					t.Fatal(err)
				}
				if v := lookup(); v == nil || v.Status != "support_incomplete" || v.Root != "" || v.Call != "" {
					t.Fatalf("missing child proof after transfer: %+v", v)
				}
			}
		})
	}
}
