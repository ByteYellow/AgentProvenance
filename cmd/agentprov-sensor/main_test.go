package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/i18n"
	"github.com/byteyellow/agentprovenance/internal/sensor"
)

func TestSensorHelpAndInvalidFlagsDoNotStartCapture(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--lang", "zh-CN", "--help"}, 0, "发现并跟踪可见容器"},
		{[]string{"--help", "--lang=zh-CN"}, 0, "用法：agentprov-sensor"},
		{[]string{"--help"}, 0, "Usage: agentprov-sensor"},
		{[]string{"--lang", "zh-CN", "--tls-max-targets", "Copy"}, 2, "无法解析"},
		{[]string{"--unknown", "--lang", "zh-CN"}, 2, "未定义选项：-unknown"},
		{[]string{"--lang", "zh-CN", "--tls-max-targets"}, 2, "缺少参数"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(tt.args, &stdout, &stderr, func(io.Writer, sensor.Options) error { t.Fatal("started capture on help/parse failure"); return nil })
		if code != tt.code || !strings.Contains(stderr.String(), tt.want) || stdout.Len() != 0 {
			t.Errorf("args %v code=%d out=%s err=%s", tt.args, code, stdout.String(), stderr.String())
		}
	}
}

func TestSensorLanguageLeavesTelemetryAndReadyUnchanged(t *testing.T) {
	for _, lang := range []i18n.Locale{i18n.English, i18n.Chinese} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--lang", string(lang), "--auto-tls=false"}, &stdout, &stderr, func(out io.Writer, opts sensor.Options) error {
			if opts.Language != lang || opts.AutoTLS {
				t.Fatal("options changed")
			}
			opts.OnReady()
			io.WriteString(out, "{\"event\":\"Copy\"}\n")
			return i18n.Errorf("load eBPF objects: %w", i18n.Errorf("not an ELF file"))
		})
		if code != 1 || stdout.String() != "{\"event\":\"Copy\"}\n" || !strings.HasPrefix(stderr.String(), "agentprov-sensor: ready\n") {
			t.Fatal("protocol changed")
		}
		want := "load eBPF objects: not an ELF file"
		if lang == i18n.Chinese {
			want = "加载 eBPF 对象失败：不是 ELF 文件"
		}
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("wrong error: %s", stderr.String())
		}
	}
}

func TestStateReadersDefaultOnAndCanBeDisabledIndependently(t *testing.T) {
	for _, tt := range []struct {
		flags  []string
		aa, sc bool
	}{{nil, true, true}, {[]string{"--apparmor-state=false"}, false, true}, {[]string{"--seccomp-state=false"}, true, false}, {[]string{"--apparmor-state=false", "--seccomp-state=false"}, false, false}} {
		for _, lang := range []string{"en", "zh-CN"} {
			args := append([]string{"--lang", lang}, tt.flags...)
			code := run(args, io.Discard, io.Discard, func(_ io.Writer, opts sensor.Options) error {
				if opts.AppArmorState != tt.aa || opts.SeccompState != tt.sc {
					t.Fatalf("%v: wrong state reader settings: %+v", args, opts)
				}
				return nil
			})
			if code != 0 {
				t.Fatalf("flags rejected: %v", args)
			}
		}
	}
}

func TestInstalledArgvDefaultRequiresEnrolledScope(t *testing.T) {
	scope := []string{"--workspace-read-run=run-proof", "--workspace-read-root=/work", "--workspace-read-cgroup=/sys/fs/cgroup/tool"}
	for _, tc := range []struct {
		args []string
		want bool
		code int
	}{
		{nil, false, 0},
		{scope, true, 0},
		{append(scope, "--workspace-argv-commitment=false"), false, 0},
		{append(scope, "--workspace-read-profile=legacy"), false, 0},
		{append(scope, "--workspace-read-profile=split", "--workspace-argv-commitment"), true, 0},
		{[]string{"--workspace-argv-commitment"}, false, 2},
		{append(scope, "--workspace-argv-commitment=garbage"), false, 2},
	} {
		code := run(tc.args, io.Discard, io.Discard, func(_ io.Writer, opts sensor.Options) error {
			if opts.WorkspaceReads.WithDefaults().ArgvCommitment != tc.want {
				t.Errorf("%q: installed argument check = %t, want %t", tc.args, opts.WorkspaceReads.ArgvCommitment, tc.want)
			}
			return nil
		})
		if code != tc.code {
			t.Fatalf("%q: got exit %d, want %d", tc.args, code, tc.code)
		}
	}
}

func TestScopedDefaultProtectsWritesWithoutProfileFlag(t *testing.T) {
	scope := []string{"--workspace-read-run", "run-scope", "--workspace-read-root", "/work", "--workspace-read-cgroup", "/sys/fs/cgroup/job"}
	for _, tc := range []struct {
		extra       []string
		profile     string
		wantMissing bool
	}{
		{nil, "balanced", true},
		{[]string{"--workspace-read-missing-max-bytes", "0"}, "balanced", false},
		{[]string{"--workspace-read-profile=legacy"}, "legacy", false},
		{[]string{"--workspace-read-profile=compact"}, "compact", false},
	} {
		code := run(append(scope, tc.extra...), io.Discard, io.Discard, func(_ io.Writer, opts sensor.Options) error {
			w := opts.WorkspaceReads
			if w.Profile != tc.profile || (w.MissingMaxBytes > 0) != tc.wantMissing || w.Split() != (tc.profile != "legacy") {
				t.Errorf("flags %v gave %+v", tc.extra, w)
			}
			return nil
		})
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	}
}

func TestCaptureBufferAndKnownTLSFlags(t *testing.T) {
	code := run([]string{"--ring-buffer-mib", "32", "--tls-target", "/opt/client", "--tls-target", "/opt/libssl.so"}, io.Discard, io.Discard, func(_ io.Writer, opts sensor.Options) error {
		if opts.RingBufferMiB != 32 || len(opts.TLSTargets) != 2 || opts.TLSTargets[0] != "/opt/client" || opts.TLSTargets[1] != "/opt/libssl.so" {
			t.Fatalf("capture options lost: %+v", opts)
		}
		return nil
	})
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
}
