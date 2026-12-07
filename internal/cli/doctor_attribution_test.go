package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDoctorAttributionReadOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run#x?mode=rw")
	run := func(args ...string) ([]byte, error) {
		cmd := doctorCmd(&root)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.Bytes(), err
	}
	if _, err := run("--run", "missing"); err == nil {
		t.Fatal("opened missing database")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("created data root: %v", err)
	}
	if _, err := auditCLI(t, root, auditCLIRecord); err != nil {
		t.Fatal(err)
	}
	data, err := run("--run", "run-audit", "--json")
	var report struct {
		Count int            `json:"events_scanned"`
		Audit map[string]int `json:"audit_reasons"`
	}
	if err != nil || json.Unmarshal(data, &report) != nil || report.Count != 1 || report.Audit["clock_uncertainty"] != 1 {
		t.Fatalf("bad saved diagnostics: %s err=%v", data, err)
	}
	for _, args := range [][]string{{"--run", ""}, {"--run", "r", "--sensor", "off"}, {"--run", "r", "--", "true"}} {
		if _, err = run(args...); err == nil {
			t.Fatalf("conflicting flags: %v", args)
		}
	}
}
