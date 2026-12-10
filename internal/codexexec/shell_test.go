package codexexec

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDirectShellRetainsOnlyFixedValues(t *testing.T) {
	args := `"argv":["/usr/bin/bash","-lc","private-task-text"]`
	raw := `{` + args + `,"tty":false,"arg0":null,"sandbox":null,"env":{"SECRET":"private-task-value"}}`
	s := DirectShell([]byte(raw))
	if s == nil {
		t.Fatal("missing direct request")
	}
	data, err := json.Marshal(s)
	if err != nil || string(data) != `{"program":"/usr/bin/bash","mode":"-lc"}` {
		t.Fatalf("unexpected metadata: %s", data)
	}
	for _, bad := range []string{
		strings.Replace(raw, "false", "true", 1), strings.Replace(raw, `"tty"`, `"TTY"`, 1),
		strings.Replace(raw, `"arg0":null`, `"arg0":""`, 1), strings.Replace(raw, `"sandbox":null`, `"sandbox":{}`, 1),
		strings.Replace(raw, `"-lc"`, `"-i"`, 1), strings.Replace(raw, `"private-task-text"`, `"a","b"`, 1),
		strings.Replace(raw, "/usr/bin/bash", "/work/bash", 1), strings.Replace(raw, `"private-task-text"`, `""`, 1),
	} {
		if DirectShell([]byte(bad)) != nil {
			t.Fatal("unsupported launch metadata accepted")
		}
	}
}

func TestReceiptMarkerBindsVersionAndDeclaration(t *testing.T) {
	r := Receipt{Schema: SchemaV1, Connection: "ZULKaAWsKLjpHEI1wAjfMw", Handle: "37972"}
	if r.ExpectedMarker() != "AACUVPUESNtEcMTAk77Eyw" {
		t.Fatal("legacy marker changed")
	}
	s := &ShellLaunch{Program: "/usr/bin/bash", Mode: "-lc"}
	r.Shell = s
	if r.ExpectedMarker() != "" {
		t.Fatal("legacy shell assertion accepted")
	}
	r.Schema = Schema
	first := r.ExpectedMarker()
	if first == "" {
		t.Fatal("missing v2 marker")
	}
	s.Mode = "-c"
	if first == r.ExpectedMarker() {
		t.Fatal("mode not committed")
	}
	s.Mode = "-lc"
	s.Program = "/bin/bash"
	if first == r.ExpectedMarker() {
		t.Fatal("image not committed")
	}
	r.Shell = nil
	if first == r.ExpectedMarker() || r.ExpectedMarker() == "AACUVPUESNtEcMTAk77Eyw" {
		t.Fatal("marker versions collide")
	}
}
