package hooksbridge

import (
	"errors"
	"path"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/correlation"
)

// Resolve the receiver's tick-resolution births to exact kernel generations.
// Both identities and the observed parent edge must agree; two births in the
// same tick cannot be distinguished using the operator's registration.
func resolveHostObserver(reg CodexExecutorRegistration, events []correlationEvent) (string, error) {
	h := reg.HostReceipt
	client, ob := h.Client, h.Observer
	if h.Schema != codexexec.HostSchema || h.Host != reg.Host || h.ClockHz == 0 || uint64(1e9)%h.ClockHz != 0 ||
		ob.PID < 1 || client.PID < 1 || ob.PID == client.PID || ob.Parent != client.PID ||
		ob.Cgroup == 0 || ob.Cgroup != client.Cgroup || reg.Cgroup != strconv.FormatUint(ob.Cgroup, 10) ||
		ob.Namespace != client.Namespace || client.SHA256 != reg.SHA256 || !executorRef.MatchString("sha256:"+ob.SHA256) ||
		!executorRef.MatchString("sha256:"+h.Digest) {
		return "", errors.New("host receipt does not match execution registration")
	}
	origin, valid := correlation.CaptureOrigin([]map[string]any{{"host_id": h.Host, "boot_id": h.Boot}}, 0)
	if !valid || h.Boot == "" {
		return "", errors.New("invalid host receipt origin")
	}
	type identity struct {
		generations map[string]bool
		image       *correlationEvent
		conflict    bool
	}
	c, o := identity{generations: map[string]bool{}}, identity{generations: map[string]bool{}}
	for i := range events {
		e := &events[i]
		if e.scope.source != "agentprov_ebpf" || e.scope.origin != origin || e.scope.cgroup != reg.Cgroup {
			continue
		}
		t, d := client, &c
		if e.scope.pid == int64(ob.PID) {
			t, d = ob, &o
		} else if e.scope.pid != int64(client.PID) {
			continue
		}
		id := e.scope.instance
		if id == "" || correlation.CanonicalProcessInstance(id, e.scope.pid) != id {
			continue
		}
		parts := strings.Split(id, ":")
		birth, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil || parts[0] != h.Boot || birth/(uint64(1e9)/h.ClockHz) != t.Ticks {
			continue
		}
		d.generations[id] = true
		if e.typ != "execve" {
			continue
		}
		image := e.imageWithoutArgs
		if e.image != nil {
			image = e.image.path
		}
		if !path.IsAbs(image) || d == &c && image != reg.Path || d.image != nil {
			d.conflict = true
		}
		d.image = e
	}
	if c.conflict || o.conflict || len(c.generations) != 1 || len(o.generations) != 1 || c.image == nil || o.image == nil ||
		o.image.parentInstance != c.image.scope.instance || o.image.ppid != int64(client.PID) ||
		o.image.nativeTick <= c.image.nativeTick || c.image.nativeTick == 0 {
		return "", errors.New("host receipt lacks an unambiguous kernel client and observer generation")
	}
	return o.image.scope.instance, nil
}
