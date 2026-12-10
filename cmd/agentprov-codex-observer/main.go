// agentprov-codex-observer is an opt-in local stdio transport for a pinned native Codex exec-server.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
)

const maxFrame = 64 << 20

var logicalHandle = codexexec.LogicalHandle

type envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

func frame(r *bufio.Reader) ([]byte, error) {
	var b []byte
	for {
		p, err := r.ReadSlice('\n')
		if len(b)+len(p) > maxFrame {
			return nil, errors.New("native protocol frame exceeds observation limit")
		}
		b = append(b, p...)
		if err == io.EOF && len(b) > 0 {
			return nil, io.ErrUnexpectedEOF
		}
		if err != bufio.ErrBufferFull {
			return b, err
		}
	}
}

type routes struct {
	workers    map[string]*worker
	order      []string
	shared     map[string]bool
	limit      int
	ready      bool
	sharedOnly bool
}

func (r *routes) retireExcessFinished() {
	if r.limit <= 0 {
		return
	}
	finished := 0
	for _, h := range r.order {
		if w := r.workers[h]; w != nil && !w.reused && w.finished.Load() {
			finished++
		}
	}
	capLimit := 2 * r.limit
	if finished <= capLimit {
		return
	}
	kept := r.order[:0]
	for _, h := range r.order {
		w := r.workers[h]
		if w == nil {
			continue
		}
		if finished > capLimit && !w.reused && w.finished.Load() {
			delete(r.workers, h)
			finished--
			if !w.reaped.Swap(true) {
				if w.in != nil {
					_ = w.in.Close()
				}
				if w.cmd != nil {
					go func(old *worker) { _ = old.cmd.Wait() }(w)
				}
			}
			continue
		}
		kept = append(kept, h)
	}
	r.order = kept
}

// nil means forward unchanged to the original server. Never retry a start that has been sent.
func (r *routes) pick(method, handle string, id json.RawMessage, spawn func(string, json.RawMessage) (*worker, error)) (*worker, bool, bool) {
	if !strings.HasPrefix(method, "process/") {
		return nil, false, false
	}
	if w := r.workers[handle]; w != nil {
		if method == "process/start" {
			// The original peer owns any duplicate, even after closure.
			w.reused = true
		}
		return w, false, method == "process/start"
	}
	_, valid := logicalHandle(handle)
	if method == "process/start" && valid && (!r.ready || len(id) == 0) {
		r.sharedOnly = true
	}
	if r.sharedOnly || !r.ready || method != "process/start" || !valid || len(id) == 0 || r.shared[handle] {
		return nil, false, false
	}
	// A closed process frees its execution slot. Retain the original peer for
	// late output reads; never send an unrelated start to that identity.
	active := 0
	for _, w := range r.workers {
		if w.reused || !w.finished.Load() {
			active++
		}
	}
	if active >= r.limit {
		if r.shared == nil {
			r.shared = make(map[string]bool)
		}
		if len(r.shared) < codexexec.MaxRecords {
			r.shared[handle] = true
		} else {
			r.sharedOnly = true
		}
		return nil, false, false
	}
	w, err := spawn(handle, id)
	if err != nil {
		// Once an identity has gone to the shared peer, subsequent operations must keep that route.
		r.sharedOnly = true
		return nil, false, false
	}
	r.workers[handle] = w
	r.order = append(r.order, handle)
	r.retireExcessFinished()
	return w, true, false
}

type worker struct {
	cmd         *exec.Cmd
	in          io.WriteCloser
	out         *bufio.Reader
	receipt     observation
	firstID     string
	reused      bool // input loop only
	mu          sync.Mutex
	terminateID string
	invalidated bool
	exited      atomic.Bool
	finished    atomic.Bool
	reaped      atomic.Bool
}

func invalidation(method string, duplicate, exited bool) string {
	if duplicate {
		return "handle_reused"
	}
	if !exited && method != "process/start" && method != "process/read" {
		return "execution_modified"
	}
	return ""
}

func (w *worker) before(req envelope, duplicate bool) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.invalidated {
		return ""
	}
	state := invalidation(req.Method, duplicate, w.exited.Load())
	id := string(req.ID)
	if w.terminateID != "" && w.terminateID == id {
		state = "execution_modified" // overlapping IDs cannot prove a no-op
	} else if state != "" && req.Method == "process/terminate" && w.terminateID == "" &&
		id != "" && id != "null" && id != w.firstID {
		w.terminateID = id
		return ""
	}
	if state != "" {
		w.terminateID = ""
		w.invalidated = true
	}
	return state
}

// A terminate can race a natural exit. Keep the launch only on the matching
// stock no-op reply. A later exit notification alone cannot clear the veto.
func (w *worker) terminationFailed(line []byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.terminateID == "" {
		return false
	}
	var reply envelope
	if line != nil && (json.Unmarshal(line, &reply) != nil || reply.Method != "" || string(reply.ID) != w.terminateID) {
		return false
	}
	w.terminateID = ""
	var result struct {
		Running *bool `json:"running"`
	}
	if len(reply.Error) == 0 && json.Unmarshal(reply.Result, &result) == nil && result.Running != nil && !*result.Running {
		return false
	}
	w.invalidated = true
	return true
}

func terminalNotice(w *worker, line []byte) (exit, closed uint64) {
	if w.receipt.Handle == "" || (!bytes.Contains(line, []byte(`"process/exited"`)) && !bytes.Contains(line, []byte(`"process/closed"`))) {
		return 0, 0
	}
	var n struct {
		Method string
		ID     json.RawMessage
		Params struct {
			ProcessID string
			ExitCode  *int32
			Seq       *uint64
		}
	}
	if json.Unmarshal(line, &n) != nil || len(n.ID) != 0 || n.Params.ProcessID != w.receipt.Handle || n.Params.Seq == nil {
		return 0, 0
	}
	if n.Method == "process/exited" && n.Params.ExitCode != nil {
		return *n.Params.Seq, 0
	}
	if n.Method == "process/closed" {
		return 0, *n.Params.Seq
	}
	return 0, 0
}

type observation = codexexec.Receipt

func token() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), err
}

func start(ctx context.Context, binary, marker string) (*worker, error) {
	c := exec.CommandContext(ctx, binary, "exec-server", "--listen", "stdio")
	// Only the observer-owned server's argv[0] changes. Keep the native multicall basename.
	if marker != "" {
		c.Args[0] = marker + "/codex"
	}
	c.Stderr = io.Discard
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	o, err := c.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = c.Start(); err != nil {
		in.Close()
		o.Close()
		return nil, err
	}
	return &worker{cmd: c, in: in, out: bufio.NewReader(o)}, nil
}

func birth(pid int) (uint64, error) {
	b, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		return 0, e
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, errors.New("missing process identity")
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 {
		return 0, errors.New("short process identity")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

func serve(ctx context.Context, binary string, n int, base observation, receipts, output io.Writer, input io.Reader) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	primary, err := start(ctx, binary, "")
	if err != nil {
		cancel()
		return err
	}
	all := []*worker{primary}
	var writers, records sync.Mutex
	var pumps sync.WaitGroup
	var recordErr error
	receiptDigest := sha256.New()
	count := 0
	closing := make(chan struct{})
	if closer, ok := input.(io.Closer); ok {
		stop := context.AfterFunc(ctx, func() { _ = closer.Close() })
		defer stop()
	}
	defer func() {
		close(closing)
		for _, w := range all {
			if w.in != nil && !w.reaped.Load() {
				_ = w.in.Close()
			}
		}
		timer := time.AfterFunc(2*time.Second, cancel)
		pumps.Wait()
		if result == nil {
			result = recordErr
		}
		if result == nil && ctx.Err() == nil {
			seal := base
			seal.State = "connection_closed"
			seal.Records = count
			seal.RecordsHash = hex.EncodeToString(receiptDigest.Sum(nil))
			result = json.NewEncoder(receipts).Encode(seal)
		}
		timer.Stop()
		cancel()
		for _, w := range all {
			if w.cmd != nil && !w.reaped.Swap(true) {
				_ = w.cmd.Wait()
			}
		}
	}()
	record := func(o observation, state string) {
		records.Lock()
		defer records.Unlock()
		o.State = state
		if recordErr == nil {
			recordErr = json.NewEncoder(io.MultiWriter(receipts, receiptDigest)).Encode(o)
			if recordErr == nil {
				count++
			}
		}
	}
	pump := func(w *worker) {
		pumps.Add(1)
		go func() {
			defer pumps.Done()
			first := w.firstID
			var exitSeq, closedSeq uint64
			accepted := false
			defer func() {
				if w.terminationFailed(nil) {
					record(w.receipt, "execution_modified")
				}
				if first != "" {
					record(w.receipt, "start_unconfirmed")
				}
			}()
			for {
				line, e := frame(w.out)
				if e != nil {
					select {
					case <-closing:
					default:
						cancel()
					}
					return
				}
				if first != "" {
					var msg envelope
					if json.Unmarshal(line, &msg) == nil && string(msg.ID) == first && msg.Method == "" {
						var result struct {
							ProcessID string `json:"processId"`
						}
						state := "start_unconfirmed"
						if len(msg.Error) == 0 && json.Unmarshal(msg.Result, &result) == nil && result.ProcessID == w.receipt.Handle {
							state = "start_accepted"
							accepted = true
						}
						record(w.receipt, state)
						first = ""
					}
				}
				if w.terminationFailed(line) {
					record(w.receipt, "execution_modified")
				}
				exited, closed := terminalNotice(w, line)
				if exited != 0 {
					exitSeq = exited
					w.exited.Store(true)
				}
				if closed != 0 {
					closedSeq = closed
				}
				if accepted && exitSeq != 0 && closedSeq > exitSeq {
					w.finished.Store(true)
				}
				writers.Lock()
				_, e = output.Write(line)
				writers.Unlock()
				if e != nil {
					cancel()
					return
				}
			}
		}()
	}
	pump(primary)
	r := routes{workers: map[string]*worker{}, limit: n}
	budget := newReceiptBudget(base)
	var init, initialized []byte
	var initID json.RawMessage
	firstInit := true
	resumed := false
	spawn := func(handle string, id, params json.RawMessage) (*worker, error) {
		o := base
		o.Handle = handle
		o.Terminal, _ = logicalHandle(handle)
		o.Shell = codexexec.DirectShell(params)
		m := o.ExpectedMarker()
		if m == "" {
			return nil, errors.New("invalid native start identity")
		}
		o.Marker = m
		if !budget.reserve(o) {
			fmt.Fprintln(os.Stderr, "executor receipt budget exhausted; further starts use the shared server")
			return nil, errors.New("executor receipt budget exhausted")
		}
		w, e := start(ctx, binary, m)
		if e != nil {
			return nil, e
		}
		ok := false
		defer func() {
			if !ok {
				w.in.Close()
				_ = w.cmd.Process.Kill()
				_ = w.cmd.Wait()
			}
		}()
		timer := time.AfterFunc(5*time.Second, func() { _ = w.cmd.Process.Kill() })
		defer timer.Stop()
		if _, e = w.in.Write(init); e != nil {
			return nil, e
		}
		l, e := frame(w.out)
		if e != nil {
			return nil, e
		}
		var reply envelope
		var session struct {
			Session string `json:"sessionId"`
		}
		if json.Unmarshal(l, &reply) != nil || !bytes.Equal(reply.ID, initID) || len(reply.Error) != 0 || json.Unmarshal(reply.Result, &session) != nil || session.Session == "" {
			return nil, errors.New("stock worker initialization failed")
		}
		if _, e = w.in.Write(initialized); e != nil {
			return nil, e
		}
		o.PID = w.cmd.Process.Pid
		o.Ticks, e = birth(o.PID)
		if e != nil || o.Ticks == 0 {
			return nil, errors.New("worker identity unavailable")
		}
		w.receipt = o
		w.firstID = string(id)
		ok = true
		all = append(all, w)
		pump(w)
		return w, nil
	}
	rdr := bufio.NewReader(input)
	for {
		l, e := frame(rdr)
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		var msg envelope
		var target *worker
		if json.Unmarshal(l, &msg) == nil {
			switch msg.Method {
			case "initialize":
				var par struct {
					Resume *string `json:"resumeSessionId"`
				}
				if !firstInit || json.Unmarshal(msg.Params, &par) != nil || par.Resume != nil {
					resumed = true
					r.ready = false
				}
				firstInit = false
				init = l
				initID = msg.ID
			case "initialized":
				if !resumed && len(initID) > 0 && len(msg.ID) == 0 {
					initialized = l
					r.ready = true
				}
			default:
				var par struct {
					ProcessID string `json:"processId"`
				}
				if strings.HasPrefix(msg.Method, "process/") && json.Unmarshal(msg.Params, &par) == nil {
					var duplicate bool
					target, _, duplicate = r.pick(msg.Method, par.ProcessID, msg.ID, func(h string, id json.RawMessage) (*worker, error) {
						return spawn(h, id, msg.Params)
					})
					if target != nil {
						if state := target.before(msg, duplicate); state != "" {
							record(target.receipt, state)
						}
					}
				}
			}
		}
		if target == nil {
			target = primary
		}
		if _, e = target.in.Write(l); e != nil {
			return errors.New("native transport write failed")
		}
	}
	return nil
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "receive" {
		return receive(os.Args[2:])
	}
	bin := flag.String("codex", "", "absolute path to the operator-installed Codex CLI")
	pin := flag.String("sha256", "", "required SHA-256 of the installed Codex CLI")
	dir := flag.String("receipt-dir", "", "existing private operator directory, outside workload access")
	socket := flag.String("receipt-socket", "", "operator-owned Linux receipt socket (alternative to --receipt-dir)")
	max := flag.Int("dedicated", 4, "maximum concurrent dedicated starts per stdio connection (1-16)")
	flag.Parse()
	if runtime.GOOS != "linux" || !filepath.IsAbs(*bin) || (*dir == "") == (*socket == "") ||
		(*dir != "" && !filepath.IsAbs(*dir)) || (*socket != "" && !filepath.IsAbs(*socket)) ||
		*max < 1 || *max > 16 || flag.NArg() != 0 {
		return errors.New("requires Linux, exactly one absolute receipt destination, and a valid native worker limit")
	}
	if *dir != "" {
		info, err := os.Lstat(*dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("receipt directory must be private")
		}
	}
	f, err := os.Open(*bin)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	_ = f.Close()
	if err != nil || hex.EncodeToString(h.Sum(nil)) != *pin {
		return errors.New("native executable does not match its registered digest")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return err
	}
	key, err := token()
	if err != nil {
		return err
	}
	base := observation{Schema: codexexec.Schema, Connection: key, Boot: strings.TrimSpace(string(boot)), PIDNamespace: ns, Binary: *pin}
	if *socket != "" {
		return withHostReceipt(*socket, func(w io.Writer) error {
			return serve(context.Background(), *bin, *max, base, w, os.Stdout, os.Stdin)
		})
	}
	log, err := os.OpenFile(filepath.Join(*dir, "native-"+key+".jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	return serve(context.Background(), *bin, *max, base, log, os.Stdout, os.Stdin)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
