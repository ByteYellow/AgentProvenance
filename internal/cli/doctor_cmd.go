package cli

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/launch"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
	"github.com/spf13/cobra"
)

func doctorCmd(dataDir *string) *cobra.Command {
	var (
		workdir      string
		dashAddr     string
		sensor       string
		jsonOut      bool
		attribution  bool
		remote       string
		runID        string
		runtimeCheck launch.RuntimePreflightOptions
	)
	cmd := &cobra.Command{
		Use:   "doctor [flags] [-- <agent command...>]",
		Short: "preflight launch readiness without running the agent",
		Long: "Check the host and requested agent command before `agentprov launch`: " +
			"agent binary, Claude Code hook injection, dashboard port, cgroup v2 " +
			"scope support, and kernel sensor capability. Use --remote-execution " +
			"to check a remote route, or --runtime to check local runtime dependencies.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if attribution && strings.TrimSpace(runID) == "" {
				return fmt.Errorf("doctor --attribution requires --run <id>")
			}
			if cmd.Flags().Changed("run") {
				if len(args) != 0 || strings.TrimSpace(runID) == "" {
					return fmt.Errorf("doctor --run requires a Run ID and cannot be combined with launch checks")
				}
				return diagnoseAttribution(cmd, *dataDir, runID, jsonOut)
			}
			selfExe, _ := os.Executable()
			report := launch.Preflight(launch.Options{
				DataDir:         *dataDir,
				Command:         args,
				Workdir:         workdir,
				Dashboard:       true,
				DashboardAddr:   dashAddr,
				Sensor:          sensor,
				SelfExe:         selfExe,
				RemoteExecution: remote,
			})
			report.Checks = append(report.Checks, launch.RuntimePreflight(runtimeCheck)...)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}
			launch.PrintPreflightLocale(cmd.OutOrStdout(), report, commandLanguage(cmd))
			return nil
		},
	}
	cmd.Flags().StringVar(&workdir, "workdir", "", "agent working directory to check; defaults to current directory")
	cmd.Flags().StringVar(&dashAddr, "dashboard-addr", "127.0.0.1:7396", "dashboard listen address to test")
	cmd.Flags().StringVar(&sensor, "sensor", "auto", "kernel sensor mode to check: auto or off")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit machine-readable preflight report")
	cmd.Flags().StringVar(&runID, "run", "", "diagnose saved attribution evidence instead of launch readiness")
	cmd.Flags().BoolVar(&attribution, "attribution", false, "diagnose saved execution attribution evidence for --run")
	cmd.Flags().StringVar(&remote, "remote-execution", "", "operator route to check against the executor without running a task")
	cmd.Flags().StringVar(&runtimeCheck.Runtime, "runtime", "", "optional local runtime to check: runsc or firecracker")
	cmd.Flags().StringVar(&runtimeCheck.Binary, "runtime-binary", "", "runtime executable; defaults to the runtime name on PATH")
	cmd.Flags().StringVar(&runtimeCheck.Rootfs, "runtime-rootfs", "", "selected runsc rootfs directory or Firecracker rootfs image")
	cmd.Flags().StringVar(&runtimeCheck.Kernel, "runtime-kernel", "", "selected Firecracker kernel image")
	for _, key := range []string{"workdir", "dashboard-addr", "sensor", "remote-execution", "runtime", "runtime-binary", "runtime-rootfs", "runtime-kernel"} {
		cmd.MarkFlagsMutuallyExclusive("run", key)
	}
	return cmd
}

func diagnoseAttribution(cmd *cobra.Command, root, run string, jsonOut bool) error {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(store.ResolvePaths(root).DB), RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	// Count independently reported audit gaps separately from event grades.
	report := struct {
		Run        string         `json:"run_id"`
		Rule       string         `json:"rule_version"`
		Events     int            `json:"events_scanned"`
		Grades     map[string]int `json:"event_grades"`
		Mechanisms map[string]int `json:"event_mechanisms,omitempty"`
		Reasons    map[string]int `json:"event_reasons"`
		Audit      map[string]int `json:"audit_reasons"`
	}{run, correlation.AttributionRule, 0, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}}
	opts := telemetry.ListOptions{Filter: telemetry.Filter{RunID: run}, Limit: 1000}
	for {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		page, err := telemetry.ListEventsPage(db, opts)
		if err != nil {
			return err
		}
		if err = telemetry.AttachAttribution(db, page.Events); err != nil {
			return err
		}
		report.Events += len(page.Events)
		for _, e := range page.Events {
			if a := e.Attribution; a != nil {
				report.Grades[string(a.Grade)]++
				if a.Mechanism != "" {
					report.Mechanisms[a.Mechanism]++
				}
				for _, r := range a.Reasons {
					report.Reasons[string(r)]++
				}
			}
		}
		if !page.HasMore {
			break
		}
		opts.Cursor = page.NextCursor
	}
	audit := telemetry.AuditAssociationOptions{RunID: run, Limit: 500}
	for {
		page, err := telemetry.BuildAuditAssociations(cmd.Context(), db, audit)
		if err != nil {
			return err
		}
		for _, a := range page.Items {
			for _, r := range a.Reasons {
				report.Audit[string(r)]++
			}
		}
		if !page.HasMore {
			break
		}
		audit.Cursor = page.NextCursor
	}
	if jsonOut {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	fmt.Fprintf(cmd.OutOrStdout(), commandText(cmd, "Attribution: %d saved events scanned (%s)\n"), report.Events, report.Rule)
	printCounts(cmd, "Event grade", report.Grades)
	printCounts(cmd, "Event mechanism", report.Mechanisms)
	printCounts(cmd, "Event diagnostic", report.Reasons)
	printCounts(cmd, "Audit diagnostic", report.Audit)
	return nil
}
