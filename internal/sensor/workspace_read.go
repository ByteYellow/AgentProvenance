package sensor

import (
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const WorkspaceOpenSchema = "agentprov.workspace_open/v1"
const WorkspacePathSchema = "agentprov.workspace_path/v1"
const WorkspaceOpenCoverageSchema = "agentprov.workspace_open_coverage/v1"
const WorkspaceSpreadCoverageSchema = "agentprov.workspace_open_coverage/v2"
const WorkspaceMissingSchema = "agentprov.workspace_missing_lookup/v1"
const WorkspaceMissingCoverageSchema = "agentprov.workspace_open_coverage/v3"
const WorkspaceLaneCoverageSchema = "agentprov.workspace_open_coverage/v4"
const WorkspaceBalancedCoverageSchema = "agentprov.workspace_open_coverage/v5"
const WorkspaceBatchCoverageSchema = "agentprov.workspace_open_coverage/v6"
const WorkspaceExecutionCoverageSchema = "agentprov.workspace_execution_coverage/v1"

const workspaceMissingDefaultBytes = 4 << 20

const (
	WorkspaceBalanced  = "balanced"
	WorkspaceSplit     = "split"
	WorkspaceCompact   = "compact"
	WorkspaceAggregate = "aggregate"
)

func (w WorkspaceReadOptions) Split() bool {
	return w.Profile == WorkspaceBalanced || w.Profile == WorkspaceSplit || w.Profile == WorkspaceCompact || w.Profile == WorkspaceAggregate
}

// Scope enrollment is still explicit. The spool and sensor must use the same policy.
func (w WorkspaceReadOptions) WithDefaults() WorkspaceReadOptions {
	if w.Profile == "" && w.enabled() {
		w.Profile = WorkspaceBalanced
	}
	if w.Profile == WorkspaceBalanced && w.enabled() && !w.argvConfigured {
		w.ArgvCommitment = true
	}
	if w.Profile == WorkspaceBalanced && w.enabled() && !w.missingConfigured && w.MissingMaxBytes == 0 {
		w.MissingMaxBytes = workspaceMissingDefaultBytes
		w.implicitMissing = true
	}
	return w
}

func (o Options) splitReadMode() uint32 {
	if o.WorkspaceReads.Profile == "" || o.WorkspaceReads.Profile == WorkspaceBalanced {
		if o.AppArmorState || o.SeccompState {
			return 4 // Coalesce sampling hints; TLS discovery is independent.
		}
		return 3
	}
	if !o.WorkspaceReads.Split() {
		return 0
	}
	if o.AutoTLS || o.AppArmorState || o.SeccompState {
		return 1
	}
	// The generic open probe normally feeds discovery and state sampling.
	// Only its sensitive reads reach normalize's output.
	return 2
}

var sensitiveReadMarkers = [...]string{
	".ssh", ".aws", "id_rsa", "id_ed25519", "credentials", ".env",
	"secret", "/etc/shadow", "/etc/passwd", ".pem", ".kube/config", "_token",
}

func sensitiveReadPath(p string) bool {
	for _, s := range sensitiveReadMarkers {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

type WorkspaceReadOptions struct {
	Profile                          string
	ArgvCommitment                   bool
	argvConfigured                   bool
	RunID, Cgroup, Root, DisplayRoot string
	RootPID                          int
	Exclude                          []string
	MaxEvents, MaxBytes              int
	MissingMaxBytes                  int
	missingConfigured                bool
	implicitMissing                  bool
	SpreadOver                       time.Duration
}

// Both the standalone sensor and the durable supervisor accept the same scope.
func (w *WorkspaceReadOptions) RegisterFlags(flags interface {
	BoolFunc(string, string, func(string) error)
	StringVar(*string, string, string, string)
	IntVar(*int, string, int, string)
	Func(string, string, func(string) error)
}) {
	flags.StringVar(&w.RunID, "workspace-read-run", "", "Run ID for scoped read-only open metadata")
	flags.StringVar(&w.Profile, "workspace-read-profile", "", "scoped capture: balanced (default, rate limited), legacy, split, compact, or aggregate (lossy)")
	flags.BoolFunc("workspace-argv-commitment", "verify installed arguments in the enrolled cgroup (balanced: on; set false for sensitive commands)", func(v string) error {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		w.ArgvCommitment, w.argvConfigured = on, true
		return nil
	})
	flags.StringVar(&w.Cgroup, "workspace-read-cgroup", "", "dedicated cgroup v2 directory for this Run")
	flags.StringVar(&w.Root, "workspace-read-root", "", "workspace directory in the sensor or selected workload mount")
	flags.Func("workspace-read-root-pid", "resolve the workspace in the mount of this host-visible workload PID in the selected cgroup", func(v string) error {
		pid, err := strconv.ParseInt(v, 10, 32)
		if err != nil || pid <= 0 {
			return errors.New("expected a positive workload PID")
		}
		w.RootPID = int(pid)
		return nil
	})
	flags.StringVar(&w.DisplayRoot, "workspace-read-display-root", "", "absolute workspace path as seen by the workload (defaults to the pinned root path)")
	flags.Func("workspace-read-exclude", "omit a resolved workspace-relative file or subtree (repeatable)", func(v string) error { w.Exclude = append(w.Exclude, v); return nil })
	flags.IntVar(&w.MaxEvents, "workspace-read-max-events", 0, "individual operations per stream (default: 32768 records; balanced can batch successful opens)")
	flags.IntVar(&w.MaxBytes, "workspace-read-max-bytes", 0, "workspace JSONL data bytes per capture (0 selects 16 MiB)")
	flags.Func("workspace-read-missing-max-bytes", "additional JSONL budget for verified final-component ENOENT results (balanced: 4 MiB; 0: off; maximum 16 MiB)", func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		w.MissingMaxBytes, w.missingConfigured = n, true
		return nil
	})
	flags.Func("workspace-read-spread-over", "spread the existing workspace record and byte budgets over this duration (0: first come, first served)", func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return err
		}
		w.SpreadOver = d
		return nil
	})
}

type WorkspaceReadCapability struct {
	BatchMaxRows         int    `json:"batch_max_rows,omitempty"`
	ArgvCommitment       bool   `json:"argv_commitment,omitempty"`
	Profile              string `json:"profile,omitempty"`
	Mode                 string `json:"mode"`
	RunID                string `json:"run_id,omitempty"`
	CgroupID             string `json:"cgroup_id,omitempty"`
	RootInode            string `json:"root_inode,omitempty"`
	MountID              uint32 `json:"mount_id,omitempty"`
	DisplayRoot          string `json:"display_root,omitempty"`
	RootSource           string `json:"root_source,omitempty"`
	MaxEvents            int    `json:"max_events,omitempty"`
	MaxBytes             int    `json:"max_bytes,omitempty"`
	KernelCandidateLimit uint64 `json:"kernel_candidate_limit,omitempty"`
	BudgetSpreadMS       int64  `json:"budget_spread_ms,omitempty"`
	MissingMaxBytes      int    `json:"missing_lookup_max_bytes,omitempty"`
}

var workspaceRunID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func ValidWorkspaceRunID(id string) bool { return workspaceRunID.MatchString(id) }

func (w WorkspaceReadOptions) enabled() bool {
	return w.RunID != "" || w.Cgroup != "" || w.Root != "" || w.DisplayRoot != "" || w.RootPID != 0 || len(w.Exclude) > 0 || w.MaxEvents != 0 || w.MaxBytes != 0 || w.SpreadOver != 0 || w.MissingMaxBytes != 0
}

func (w WorkspaceReadOptions) Validate() error {
	if w.ArgvCommitment && !w.enabled() {
		return errors.New("argument commitments require an enrolled workspace")
	}
	if w.Profile != "" && w.Profile != "legacy" && !w.Split() {
		return errors.New("invalid workspace read profile")
	}
	if w.Split() && !w.enabled() {
		return errors.New("split capture requires an enrolled workspace")
	}
	if !w.enabled() {
		return nil
	}
	if !ValidWorkspaceRunID(w.RunID) || !workspaceAbs(w.Cgroup) || !workspaceAbs(w.Root) {
		return errors.New("workspace reads require a run ID, an absolute cgroup directory and an absolute workspace directory")
	}
	if w.RootPID < 0 || w.RootPID > 1<<31-1 {
		return errors.New("workspace mount PID is outside the supported range")
	}
	if w.DisplayRoot != "" && !workspaceAbs(w.DisplayRoot) {
		return errors.New("workspace display root must be a clean absolute directory other than /")
	}
	if w.MaxEvents < 0 || w.MaxEvents > 1000000 || w.MaxBytes < 0 || w.MaxBytes > 256<<20 {
		return errors.New("workspace read limits exceed the supported range")
	}
	if w.MissingMaxBytes < 0 || w.MissingMaxBytes > 16<<20 {
		return errors.New("workspace missing lookup byte limit must be between zero and 16 MiB")
	}
	if w.SpreadOver != 0 && (w.SpreadOver < time.Second || w.SpreadOver > 24*time.Hour || w.SpreadOver%time.Millisecond != 0) {
		return errors.New("workspace budget spread must be zero or a whole number of milliseconds from one second to 24 hours")
	}
	if len(w.Exclude) > 64 {
		return errors.New("at most 64 workspace exclusion paths are allowed")
	}
	for _, s := range w.Exclude {
		if s == "" || s == "." || s == ".." || path.IsAbs(s) || path.Clean(s) != s || strings.HasPrefix(s, "../") || len(s) > 512 || !workspaceText(s) {
			return errors.New("workspace exclusions must be clean relative paths")
		}
	}
	return nil
}

// Open a quarter of the budget immediately. Unused capacity carries forward;
// late delivery never advances the allowance beyond the captured kernel time.
func workspaceAllowance(limit, elapsedMS, horizonMS uint64) uint64 {
	if horizonMS == 0 || elapsedMS >= horizonMS {
		return limit
	}
	first := (limit + 3) / 4
	// MaxBytes <= 256 MiB and the validated horizon is at most 86,400,000 ms.
	return first + (limit-first)*elapsedMS/horizonMS
}

func workspaceText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func workspaceAbs(s string) bool {
	return path.IsAbs(s) && s != "/" && len(s) <= 4095 && path.Clean(s) == s && workspaceText(s)
}

func (w WorkspaceReadOptions) excluded(rel string) bool {
	for _, s := range w.Exclude {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

func workspaceParts(bytes []byte, used, depth int) (string, bool) {
	if used == 0 && depth == 0 {
		return ".", true
	}
	if used <= 0 || used > len(bytes) || depth <= 0 || depth > 32 || bytes[used-1] != 0 {
		return "", false
	}
	parts := strings.Split(string(bytes[:used-1]), "\x00")
	if len(parts) != depth {
		return "", false
	}
	for _, s := range parts {
		if s == "" || s == "." || s == ".." || len(s) > 255 || strings.Contains(s, "/") || !workspaceText(s) {
			return "", false
		}
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/"), true
}
