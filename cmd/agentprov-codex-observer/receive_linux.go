package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"golang.org/x/sys/unix"
)

type hostProcess = codexexec.HostProcess

type pinnedProcess struct {
	hostProcess
	fd       int
	dev, ino uint64
}

func (p pinnedProcess) alive() bool {
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0
}

func processFacts(pid int) (hostProcess, error) {
	base := fmt.Sprintf("/proc/%d/", pid)
	v := hostProcess{PID: pid}
	stat, err := os.ReadFile(base + "stat")
	if err != nil {
		return v, err
	}
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return v, errors.New("missing process stat")
	}
	fields := strings.Fields(string(stat[i+1:]))
	if len(fields) < 20 {
		return v, errors.New("short process stat")
	}
	if v.Parent, err = strconv.Atoi(fields[1]); err != nil {
		return v, err
	}
	if v.Ticks, err = strconv.ParseUint(fields[19], 10, 64); err != nil || v.Ticks == 0 {
		return v, errors.New("missing process birth")
	}
	if v.Namespace, err = os.Readlink(base + "ns/pid"); err != nil {
		return v, err
	}
	b, err := os.ReadFile(base + "cgroup")
	if err != nil {
		return v, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return v, errors.New("invalid host cgroup path")
		}
		var s unix.Stat_t
		if err := unix.Stat(filepath.Join("/sys/fs/cgroup", name), &s); err != nil {
			return v, err
		}
		v.Cgroup = s.Ino
		return v, nil
	}
	return v, errors.New("requires host cgroup v2")
}

func pinProcess(pid int, digest string, cgroup uint64) (p pinnedProcess, err error) {
	p.fd, err = unix.PidfdOpen(pid, 0)
	if err != nil {
		return p, err
	}
	defer func() {
		if err != nil {
			unix.Close(p.fd)
		}
	}()
	if p.hostProcess, err = processFacts(pid); err != nil {
		return p, err
	}
	if p.Cgroup != cgroup {
		return p, errors.New("cgroup does not match registration")
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return p, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return p, err
	}
	p.dev, p.ino = uint64(st.Dev), st.Ino
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return p, err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return p, errors.New("executable digest does not match registration")
	}
	p.SHA256 = digest
	if !p.current(false) {
		return p, errors.New("process identity changed during registration")
	}
	return p, nil
}

// An observer may be reparented when an app-server closes stdin and exits.
// Its own pidfd, image, generation and cgroup must still match at delivery.
func (p pinnedProcess) current(reparented bool) bool {
	v, err := processFacts(p.PID)
	var st unix.Stat_t
	return err == nil && v.PID == p.PID && v.Ticks == p.Ticks && v.Cgroup == p.Cgroup && v.Namespace == p.Namespace &&
		(reparented || v.Parent == p.Parent) && unix.Stat(fmt.Sprintf("/proc/%d/exe", p.PID), &st) == nil &&
		uint64(st.Dev) == p.dev && st.Ino == p.ino && p.alive()
}

type hostReceiver struct {
	client                       pinnedProcess
	observerSHA, host, boot, out string
	hz                           uint64
	uid                          int
}

func authenticatedPeer(c *net.UnixConn) (*unix.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var u *unix.Ucred
	var se error
	err = raw.Control(func(fd uintptr) {
		u, se = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if se == nil {
			se = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		}
	})
	if err != nil {
		return nil, err
	}
	return u, se
}

func senderMatches(oob []byte, peer *unix.Ucred) bool {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	valid := false
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_RIGHTS {
			fds, _ := unix.ParseUnixRights(m)
			for _, fd := range fds {
				unix.Close(fd)
			}
		}
		if u, e := unix.ParseUnixCredentials(m); e == nil && *u == *peer {
			valid = true
		}
	}
	return valid && len(msgs) == 1
}

func (r hostReceiver) handle(c *net.UnixConn) error {
	u, err := authenticatedPeer(c)
	if err != nil || u == nil || int(u.Uid) != r.uid || !r.client.current(false) {
		return errors.New("unregistered receipt peer")
	}
	facts, err := processFacts(int(u.Pid))
	if err != nil || facts.Parent != r.client.PID || facts.Cgroup != r.client.Cgroup {
		return errors.New("receipt peer is outside registered process scope")
	}
	observer, err := pinProcess(int(u.Pid), r.observerSHA, r.client.Cgroup)
	if err != nil {
		return err
	}
	defer unix.Close(observer.fd)
	if observer.Parent != r.client.PID || !r.client.current(false) {
		return errors.New("registered parent changed")
	}
	if _, err = c.Write([]byte{'R'}); err != nil {
		return err
	}
	packet := make([]byte, maxReceiptPacket+1)
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred)+unix.CmsgSpace(4*16))
	n, nc, flags, _, err := c.ReadMsgUnix(packet, oob)
	match := senderMatches(oob[:nc], u)
	if err != nil || !match || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > maxReceiptPacket || !observer.current(true) {
		return errors.New("incomplete receipt or changed sender identity")
	}
	data := packet[:n]
	conn, err := codexexec.SealedConnection(data, r.boot, observer.Namespace, r.client.SHA256)
	if err != nil {
		return err
	}
	meta := codexexec.HostReceipt{Schema: codexexec.HostSchema, Host: r.host, Boot: r.boot, ClockHz: r.hz, Connection: conn,
		Client: r.client.hostProcess, Observer: observer.hostProcess, Digest: fmt.Sprintf("%x", sha256.Sum256(data))}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(r.out, ".incoming-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, body := range map[string][]byte{"receipts.jsonl": data, "host.json": append(b, '\n')} {
		f, e := os.OpenFile(filepath.Join(tmp, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(body)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	if err = syncDir(tmp); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, filepath.Join(r.out, "native-"+conn), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = syncDir(r.out); err != nil {
		return err
	}
	_, err = c.Write([]byte{'S'})
	return err
}

func syncDir(name string) error {
	f, e := os.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func receive(args []string) error {
	f := flag.NewFlagSet("receive", flag.ContinueOnError)
	sock := f.String("socket", "", "new host Unix socket with operator-controlled parent directory")
	out := f.String("output-dir", "", "existing private host directory outside the workload")
	pid := f.Int("client-pid", 0, "registered native app-server PID in the host namespace")
	ticks := f.Uint64("client-start-ticks", 0, "registered app-server birth from host procfs")
	cg := f.Uint64("cgroup-id", 0, "registered host cgroup v2 inode")
	bin := f.String("client-sha256", "", "SHA-256 of registered app-server and its native exec-server")
	obs := f.String("observer-sha256", "", "SHA-256 of installed observer")
	uid := f.Int("peer-uid", os.Getuid(), "permitted observer UID on the host")
	timeout := f.Duration("timeout", 10*time.Minute, "total time for collecting sealed connections")
	once := f.Bool("once", false, "finish after one sealed connection")
	if e := f.Parse(args); e != nil {
		return e
	}
	isSHA := func(s string) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
	}
	*bin = strings.ToLower(strings.TrimSpace(*bin))
	*obs = strings.ToLower(strings.TrimSpace(*obs))
	if !filepath.IsAbs(*sock) || !filepath.IsAbs(*out) || *pid <= 0 || *ticks == 0 || *cg == 0 || *uid < 0 || *timeout < 0 ||
		!isSHA(*bin) || !isSHA(*obs) || f.NArg() != 0 {
		return errors.New("invalid host receipt registration")
	}
	i, e := os.Lstat(*out)
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return errors.New("receipt output directory must be private")
	}
	sockDir := filepath.Dir(*sock)
	if di, err := os.Lstat(sockDir); err != nil || !di.IsDir() || di.Mode()&os.ModeSymlink != 0 || di.Mode().Perm()&0022 != 0 {
		return errors.New("socket parent directory must be operator-owned and not group/world writable")
	}
	if si, err := os.Lstat(*sock); err == nil {
		if si.Mode()&os.ModeSocket == 0 {
			return errors.New("refusing to overwrite non-socket path")
		}
		if err := os.Remove(*sock); err != nil {
			return err
		}
	}
	client, e := pinProcess(*pid, *bin, *cg)
	if e != nil {
		return e
	}
	defer unix.Close(client.fd)
	if client.Ticks != *ticks {
		return errors.New("registered client birth does not match")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	host, e := os.ReadFile("/proc/1/root/etc/machine-id")
	if e != nil || strings.TrimSpace(string(host)) == "" {
		host, e = os.ReadFile("/etc/machine-id")
	}
	if e != nil || strings.TrimSpace(string(host)) == "" {
		return errors.New("host machine identity unavailable")
	}
	aux, e := unix.Auxv()
	if e != nil {
		return e
	}
	var hz uint64
	for _, a := range aux {
		if a[0] == 17 {
			hz = uint64(a[1])
		}
	} // Linux AT_CLKTCK, for /proc start ticks.
	if hz == 0 || uint64(1e9)%hz != 0 {
		return errors.New("unsupported host clock tick scale")
	}
	r := hostReceiver{client: client, observerSHA: *obs, host: strings.ToLower(strings.TrimSpace(string(host))), boot: strings.TrimSpace(string(boot)), hz: hz, out: *out, uid: *uid}
	ln, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: *sock, Net: "unixpacket"})
	if e != nil {
		return e
	}
	defer ln.Close()
	if e = os.Chmod(*sock, 0600); e != nil {
		return e
	}
	if *uid != os.Geteuid() {
		if e = unix.Fchownat(unix.AT_FDCWD, *sock, *uid, -1, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return e
		}
	}
	var deadline time.Time
	if *timeout > 0 {
		deadline = time.Now().Add(*timeout)
		if e = ln.SetDeadline(deadline); e != nil {
			return e
		}
	}
	var workers sync.WaitGroup
	var mu sync.Mutex
	saved := 0
	var last error
	active := make(map[*net.UnixConn]bool)
	finished := false
	for {
		c, e := ln.AcceptUnix()
		if e != nil {
			lastAccept := e
			mu.Lock()
			if last == nil {
				last = lastAccept
			}
			mu.Unlock()
			break
		}
		mu.Lock()
		if finished || len(active) >= 16 {
			mu.Unlock()
			c.Close()
			continue
		}
		active[c] = true
		mu.Unlock()
		workers.Add(1)
		go func(c *net.UnixConn) {
			defer workers.Done()
			defer c.Close()
			connDeadline := time.Now().Add(30 * time.Second)
			if !deadline.IsZero() && deadline.Before(connDeadline) {
				connDeadline = deadline
			}
			_ = c.SetDeadline(connDeadline)
			e := r.handle(c)
			mu.Lock()
			defer mu.Unlock()
			delete(active, c)
			if e != nil {
				last = e
				return
			}
			saved++
			if *once && !finished {
				finished = true
				_ = ln.Close()
				for pending := range active {
					_ = pending.Close()
				}
			}
		}(c)
	}
	workers.Wait()
	if saved == 0 {
		return fmt.Errorf("no verified host receipt: %w", last)
	}
	fmt.Printf("saved %d verified host receipt(s)\n", saved)
	return nil
}
