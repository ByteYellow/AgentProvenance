package uvexec

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
)

func TestReplayProductARM64(t *testing.T) {
	f, err := os.Open("testdata/product-arm64.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	versions := map[string]bool{"24.23.0": true, "26.8.1": true, "26.14.0": true}
	for scan.Scan() {
		var x struct {
			Batch     json.RawMessage
			Callbacks string
			Summary   struct {
				Node    string
				Seal    string `json:"sealed_batch_sha256"`
				Witness string `json:"witness_sha256"`
				Grades  map[string]string
				Replays map[string]struct {
					Grades map[string]string
					Edges  []string
				}
				Recipient string
			}
		}
		if err = json.Unmarshal(scan.Bytes(), &x); err != nil {
			t.Fatal(err)
		}
		s := x.Summary
		if !versions[s.Node] || c.UVDigest(x.Batch) != s.Seal || c.UVDigest([]byte(x.Callbacks)) != s.Witness {
			t.Fatal("bad batch or witness seal", s.Node)
		}
		delete(versions, s.Node)
		var b uvhandoff.Batch
		if err = json.Unmarshal(x.Batch, &b); err != nil || b.NodeVersion != s.Node || len(b.Rows) != 4 {
			t.Fatal("invalid batch", err)
		}
		byFD := map[int32]uvhandoff.Row{}
		for _, r := range b.Rows {
			if _, dup := byFD[r.FD]; dup {
				t.Fatal("reused held fd")
			}
			byFD[r.FD] = r
		}
		counts := map[string]int{}
		for _, line := range strings.Split(strings.TrimSpace(x.Callbacks), "\n") {
			var w struct {
				PID  int
				FD   int32
				Call *string
			}
			if err = json.Unmarshal([]byte(line), &w); err != nil {
				t.Fatal(err)
			}
			r, ok := byFD[w.FD]
			delete(byFD, w.FD)
			if !ok || w.PID != b.PID || r.ThreadBirthNS == 0 || r.OpenStartNS == 0 {
				t.Fatal("missing kernel operation", w)
			}
			switch {
			case w.Call == nil:
				if !r.InWorker || r.Token != 0 || r.Generation != 0 {
					t.Fatal("unmarked worker misattributed")
				}
				counts["ambiguous"]++
			case *w.Call == "main-thread":
				if r.InWorker || r.ThreadID != uint32(b.PID) || r.ToolCallID != "" {
					t.Fatal("main thread confused with worker")
				}
				counts["unknown"]++
			default:
				if !r.InWorker || r.Generation == 0 || r.ToolCallID != *w.Call {
					t.Fatal("wrong callback owner")
				}
				counts["bound"]++
			}
		}
		if len(byFD) != 0 || len(s.Grades) != 4 || counts["bound"] != 2 || counts["unknown"] != 1 || counts["ambiguous"] != 1 {
			t.Fatal("unexpected witness coverage")
		}
		for _, g := range s.Grades {
			counts[g]--
		}
		for _, v := range counts {
			if v != 0 {
				t.Fatal("query grade differs from witness")
			}
		}
		if s.Recipient != "unknown" || len(s.Replays["full"].Edges) != 2 || len(s.Replays["partial"].Edges) != 1 {
			t.Fatal("unexpected transfer result")
		}
	}
	if err = scan.Err(); err != nil || len(versions) != 0 {
		t.Fatal("incomplete versions", err, versions)
	}
}
