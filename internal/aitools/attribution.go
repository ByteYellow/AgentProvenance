package aitools

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

// AttributionToolReport summarizes v1.1 execution attribution grades,
// mechanisms, diagnostic reasons, and per-event attribution chains.
type AttributionToolReport struct {
	SchemaVersion   string                          `json:"schema_version"`
	RuleVersion     string                          `json:"rule_version"`
	RunID           string                          `json:"run_id"`
	EventID         string                          `json:"event_id,omitempty"`
	GradeFilter     string                          `json:"grade_filter,omitempty"`
	TotalItems      int                             `json:"total_items"`
	ReturnedItems   int                             `json:"returned_items"`
	Truncated       bool                            `json:"truncated"`
	NextCursor      string                          `json:"next_cursor,omitempty"`
	EventGrades     map[string]int                  `json:"event_grades"`
	EventMechanisms map[string]int                  `json:"event_mechanisms,omitempty"`
	EventReasons    map[string]int                  `json:"event_reasons"`
	Items           []telemetry.CorrelationEvidence `json:"items"`
}

func attributionTool() Tool {
	schema := objSchema(map[string]any{
		"run":   strProp("run id"),
		"event": strProp("optional specific event id to inspect"),
		"grade": map[string]any{
			"type":        "string",
			"enum":        []string{"verified", "bound", "inferred", "ambiguous", "unknown", "conflict"},
			"description": "optional attribution grade filter",
		},
		"limit": map[string]any{
			"type":        "integer",
			"minimum":     1,
			"maximum":     500,
			"default":     100,
			"description": "maximum correlation items to return (summary counts cover all matched events)",
		},
		"cursor": strProp("optional pagination cursor returned by a previous get_attribution call"),
	}, "run")
	schema["additionalProperties"] = false
	return Tool{
		Name:        "get_attribution",
		Description: "Inspect v1.1 execution attribution chains (grades: verified|bound|inferred|ambiguous|unknown|conflict, 8 diagnostic codes, mechanisms, and worker_observation) for a run or specific event. Read-only; does not modify bindings or evidence.",
		InputSchema: schema,
		Run: func(db *sql.DB, in map[string]any) (any, error) {
			runID := strArg(in, "run")
			if runID == "" {
				return nil, fmt.Errorf("get_attribution requires run")
			}
			eventID := strArg(in, "event")
			gradeFilter := strings.ToLower(strArg(in, "grade"))
			if gradeFilter != "" {
				switch correlation.Grade(gradeFilter) {
				case correlation.Verified, correlation.Bound, correlation.Inferred, correlation.Ambiguous, correlation.Unknown, correlation.Conflict:
				default:
					return nil, fmt.Errorf("invalid attribution grade filter %q", gradeFilter)
				}
			}
			limit := intArg(in, "limit", 100)
			if limit < 1 {
				limit = 1
			}
			if limit > 500 {
				limit = 500
			}
			offset := 0
			if cur := strings.TrimSpace(strArg(in, "cursor")); cur != "" {
				n, err := strconv.Atoi(cur)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("invalid cursor %q", cur)
				}
				offset = n
			}
			report, err := hooksbridge.BuildEventCorrelationReport(context.Background(), db, telemetry.CorrelationReportOptions{
				RunID:         runID,
				EventID:       eventID,
				SkipIntegrity: true,
			})
			if err != nil {
				return nil, err
			}
			out := AttributionToolReport{
				SchemaVersion:   "agentprovenance.ai_attribution/v1",
				RuleVersion:     correlation.AttributionRule,
				RunID:           runID,
				EventID:         eventID,
				GradeFilter:     gradeFilter,
				EventGrades:     map[string]int{},
				EventMechanisms: map[string]int{},
				EventReasons:    map[string]int{},
				Items:           []telemetry.CorrelationEvidence{},
			}
			matchedIdx := 0
			for _, item := range report.Items {
				grade := string(item.Attribution.Grade)
				if gradeFilter != "" && grade != gradeFilter {
					continue
				}
				out.TotalItems++
				if grade != "" {
					out.EventGrades[grade]++
				}
				if item.Attribution.Mechanism != "" {
					out.EventMechanisms[item.Attribution.Mechanism]++
				}
				for _, r := range item.Attribution.Reasons {
					out.EventReasons[string(r)]++
				}
				if matchedIdx >= offset && len(out.Items) < limit {
					out.Items = append(out.Items, item)
				} else if matchedIdx >= offset+limit {
					out.Truncated = true
				}
				matchedIdx++
			}
			out.ReturnedItems = len(out.Items)
			if out.Truncated {
				out.NextCursor = strconv.Itoa(offset + len(out.Items))
			}
			return out, nil
		},
	}
}
