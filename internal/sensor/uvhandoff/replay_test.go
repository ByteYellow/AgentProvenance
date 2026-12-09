package uvhandoff

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func score(t *testing.T, b Batch, raw []byte) int {
	t.Helper()
	var truth []struct{ ID, FD, PID int }
	if err := json.Unmarshal(raw, &truth); err != nil {
		t.Fatal(err)
	}
	if len(truth) != 34 || len(b.Rows) != 34 {
		t.Fatalf("callbacks=%d rows=%d", len(truth), len(b.Rows))
	}
	index := map[int]Row{}
	gen := map[uint64]bool{}
	for _, r := range b.Rows {
		if _, dup := index[int(r.FD)]; dup || r.OpenStartNS == 0 || r.FD < 0 {
			t.Fatal("invalid or duplicate descriptor")
		}
		index[int(r.FD)] = r
		if r.Token != 0 {
			if gen[r.Generation] || r.Generation == 0 || r.ThreadID == uint32(b.PID) {
				t.Fatal("invalid worker generation")
			}
			gen[r.Generation] = true
		}
	}
	mismatch := 0
	ids, fds := map[int]bool{}, map[int]bool{}
	for _, w := range truth {
		if w.PID != b.PID || ids[w.ID] || fds[w.FD] {
			t.Fatal("non-unique or foreign callback")
		}
		ids[w.ID], fds[w.FD] = true, true
		r, ok := index[w.FD]
		switch {
		case w.ID == 101:
			if ok {
				t.Fatal("outside hardlink included")
			}
		case w.ID == 100:
			if !ok || r.Token != 0 || r.Generation != 0 || r.ToolCallID != "" {
				t.Fatal("unmarked open claimed")
			}
		case w.ID >= 1 && w.ID <= 32:
			if !ok {
				t.Fatalf("missing held FD %d", w.FD)
			}
			if int(r.Token) != w.ID || r.ToolCallID != fmt.Sprintf("call-%d", w.ID) {
				mismatch++
			}
		default:
			t.Fatal("unexpected callback ID")
		}
		delete(index, w.FD)
	}
	if len(index) != 1 {
		t.Fatal("unexpected extra opens")
	}
	// readFile does not return a held FD: route diagnostic only.
	for _, r := range index {
		if r.Token != 501 || r.ToolCallID != "" {
			t.Fatal("readFile route missing or unregistered token claimed")
		}
	}
	if strings.HasPrefix(b.NodeVersion, "26.") && b.QueueBridge == 0 {
		t.Fatal("inlined queue not exercised")
	}
	return mismatch
}

func TestReplayARM64(t *testing.T) {
	f, err := os.Open("testdata/arm64.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	keys := map[string]bool{}
	for lines.Scan() {
		var run struct {
			Mode, PredictionSHA256, WitnessSHA256 string
			Prediction, Witness                   json.RawMessage
		}
		if err = json.Unmarshal(lines.Bytes(), &run); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(run.Prediction)) != run.PredictionSHA256 || fmt.Sprintf("%x", sha256.Sum256(run.Witness)) != run.WitnessSHA256 {
			t.Fatal("seal mismatch")
		}
		var b Batch
		if err = json.Unmarshal(run.Prediction, &b); err != nil {
			t.Fatal(err)
		}
		p, ok := profiles[b.ImageSHA256]
		k := b.NodeVersion + "/" + run.Mode
		if !ok || p.version != b.NodeVersion || keys[k] || b.Submissions != b.Takes || b.Takes != b.Returns || b.AddressReuses == 0 {
			t.Fatal("invalid capture", k)
		}
		keys[k] = true
		want := 0
		switch run.Mode {
		case "swap":
			want = 2
		case "normal":
		default:
			t.Fatal("unexpected mode")
		}
		if n := score(t, b, run.Witness); n != want {
			t.Fatalf("%s: %d mismatches, want %d", k, n, want)
		}
	}
	if err = lines.Err(); err != nil || len(keys) != 6 {
		t.Fatal("incomplete evidence set", err)
	}
}
