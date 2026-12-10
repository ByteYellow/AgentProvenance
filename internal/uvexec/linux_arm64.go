//go:build linux && arm64

package uvexec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
	"golang.org/x/sys/unix"
)

func mono() (uint64, error) {
	var t unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t)
	return uint64(t.Nano()), err
}

func captureOwned(ctx context.Context, o Options, e *epoch) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.Node, "-e", bootstrap)
	cmd.Dir = o.Workspace
	cmd.Env = []string{"UV_THREADPOOL_SIZE=2"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	if os.Geteuid() == 0 {
		u, er := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		g, eg := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
		if er != nil || eg != nil || u == 0 || g == 0 {
			return errors.New("non-root invoking workload user and group required")
		}
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(u), Gid: uint32(g)}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
			cmd.Wait()
		}
	}()
	rd := bufio.NewReaderSize(out, 128)
	barrier := func(want string) error {
		line, err := rd.ReadSlice('\n')
		if err != nil || string(line) != want+"\n" {
			return fmt.Errorf("workload did not reach %s barrier", want)
		}
		return nil
	}
	if err = barrier("ready"); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	e.scope.PID = pid
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	e.scope.Boot = strings.TrimSpace(string(boot))
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return err
	}
	i := strings.LastIndex(string(stat), ") ")
	if i < 0 {
		return errors.New("invalid child stat")
	}
	fields := strings.Fields(string(stat[i+2:]))
	if len(fields) < 20 {
		return errors.New("missing child birth")
	}
	e.scope.StartTicks, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return err
	}
	s := uvhandoff.Scope{RunID: o.Run, BootID: e.scope.Boot, PID: pid, StartTicks: e.scope.StartTicks, Workspace: o.Workspace, File: o.File, Marker: o.Marker}
	for _, d := range e.calls {
		s.Dispatches = append(s.Dispatches, uvhandoff.Dispatch{Token: d.Token, ToolCallID: d.Call})
	}
	probe, err := uvhandoff.Start(s)
	if err != nil {
		e.gap = err.Error()
		return nil
	}
	defer probe.Close()
	e.wall = time.Now().UTC()
	e.begin, err = mono()
	if err != nil {
		return err
	}
	err = json.NewEncoder(in).Encode(struct {
		Module, Marker, File string
		Preload              bool
		PreloadCode          string
		Calls                []dispatch
	}{o.Module, o.Marker, filepath.Join(o.Workspace, o.File), o.Preload, preloadSource, e.calls})
	if err != nil {
		return err
	}
	if err = barrier("sealed"); err != nil {
		e.gap = "cooperative workload did not seal"
		return nil
	}
	e.end, err = mono()
	if err != nil {
		return err
	}
	e.batch, err = probe.Finish()
	if err != nil {
		e.gap = err.Error()
		return nil
	}
	if _, err = io.WriteString(in, "close\n"); err != nil {
		return err
	}
	in.Close()
	return cmd.Wait()
}
