package codexexec

import (
	"bytes"
	"encoding/json"
)

// ShellLaunch contains only the two fixed protocol values needed to identify a
// direct, noninteractive shell. The command and environment are never retained.
type ShellLaunch struct {
	Program string `json:"program"`
	Mode    string `json:"mode"`
}

func (s ShellLaunch) valid() bool {
	switch s.Program {
	case "/bin/sh", "/bin/dash", "/bin/bash", "/bin/zsh", "/usr/bin/sh", "/usr/bin/dash", "/usr/bin/bash", "/usr/bin/zsh":
		return s.Mode == "-c" || s.Mode == "-lc"
	}
	return false
}

// Use the exact serde field names of the stock exec-server. With a sandbox or
// arg0 override the requested argument vector is not the direct-spawn contract.
func DirectShell(params json.RawMessage) *ShellLaunch {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil || !bytes.Equal(fields["tty"], []byte("false")) {
		return nil
	}
	for _, k := range []string{"sandbox", "arg0"} {
		if b, ok := fields[k]; ok && !bytes.Equal(b, []byte("null")) {
			return nil
		}
	}
	var argv []string
	if json.Unmarshal(fields["argv"], &argv) != nil || len(argv) != 3 || argv[2] == "" {
		return nil
	}
	s := &ShellLaunch{Program: argv[0], Mode: argv[1]}
	if !s.valid() {
		return nil
	}
	return s
}
