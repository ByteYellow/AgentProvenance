package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Model only the reply race: a stock worker can return running=false before
// the independent process/exited notification reaches the observer.
func TestMain(m *testing.M) {
	if len(os.Args) != 4 || os.Args[1] != "exec-server" || os.Getenv("AP_TEST_TERMINATE_REPLY") == "" {
		os.Exit(m.Run())
	}
	in := json.NewDecoder(os.Stdin)
	for {
		var req envelope
		if in.Decode(&req) != nil {
			return
		}
		switch req.Method {
		case "initialize":
			fmt.Println(`{"id":1,"result":{"sessionId":"test"}}`)
		case "process/start":
			fmt.Println(`{"id":2,"result":{"processId":"11"}}`)
		case "process/terminate":
			if line := os.Getenv("AP_TEST_TERMINATE_REPLY"); line != "no-reply" {
				fmt.Println(line)
			}
			fmt.Println(`{"method":"process/exited","params":{"processId":"11","seq":1,"exitCode":0}}`)
		}
	}
}

func TestTerminationRequiresConfirmedNoOp(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reply string
		preserve    bool
	}{
		{"confirmed-no-op", `{"id":3,"result":{"running":false}}`, true},
		{"terminated", `{"id":3,"result":{"running":true}}`, false},
		{"malformed", `{"id":3,"result":{}}`, false},
		{"mixed", `{"id":3,"error":{},"result":{"running":false}}`, false},
		{"wrong-request", `{"id":4,"result":{"running":false}}`, false},
		{"missing", "no-reply", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AP_TEST_TERMINATE_REPLY", tc.reply)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			base := observation{Schema: "agentprov.codex_executor/v2", Connection: "AAAAAAAAAAAAAAAAAAAAAA"}
			var receipts, output bytes.Buffer
			input := strings.NewReader(`{"id":1,"method":"initialize","params":{}}
{"method":"initialized","params":{}}
{"id":2,"method":"process/start","params":{"processId":"11"}}
{"id":3,"method":"process/terminate","params":{"processId":"11"}}
`)
			if err := serve(ctx, binary, 1, base, &receipts, &output, input); err != nil {
				t.Fatal(err)
			}
			var states []string
			dec := json.NewDecoder(&receipts)
			for dec.More() {
				var r observation
				if err := dec.Decode(&r); err != nil {
					t.Fatal(err)
				}
				states = append(states, r.State)
			}
			want := []string{"start_accepted", "connection_closed"}
			if !tc.preserve {
				want = []string{"start_accepted", "execution_modified", "connection_closed"}
			}
			if len(states) == 0 || states[len(states)-1] != "connection_closed" || len(states) != len(want) || !slices.Contains(states, "start_accepted") || slices.Contains(states, "execution_modified") == tc.preserve {
				t.Fatalf("got %v, want %v", states, want)
			}
		})
	}
}
