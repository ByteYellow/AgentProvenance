//go:build !linux

package record

import "os/exec"

func startCommand(cmd *exec.Cmd, _ *ExecutionScope, _ bool) error { return cmd.Start() }
