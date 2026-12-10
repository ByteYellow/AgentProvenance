package agentcontext

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/provenance"
	"github.com/byteyellow/agentprovenance/internal/redact"
	"github.com/byteyellow/agentprovenance/internal/store"
)

type Service struct {
	DB            *sql.DB
	Paths         store.Paths
	CapturePolicy *CapturePolicy
}

func sourceID(src Source) string {
	identity := []string{src.Harness, src.SessionID, src.AgentID, src.Channel}
	if src.SessionID == "" {
		identity = append(identity, src.Path)
	}
	return "source-" + digest(identity)
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Save atomically appends immutable record revisions and a processing report.
// Re-reading unchanged records is a no-op; a late result or changed snapshot is
// a new revision. Neither a retry nor a parse failure deletes earlier evidence.
func (s Service) Save(ctx context.Context, runID string, src Source, records []Record, report Coverage) (SaveResult, error) {
	if s.DB == nil || runID == "" || src.Harness == "" || src.ParserVersion == "" {
		return SaveResult{}, fmt.Errorf("context import requires database, run, harness and parser version")
	}
	if len(records) > 0 && (src.SessionID == "" || (src.Binding != "explicit" && src.Binding != "exact" && src.Binding != "matched")) {
		return SaveResult{}, fmt.Errorf("context records require an explicit, exact, or uniquely matched session binding")
	}
	if !validStatus(report.Status) {
		return SaveResult{}, fmt.Errorf("invalid context coverage status %q", report.Status)
	}
	if len(records) > MaxRecords {
		return SaveResult{}, fmt.Errorf("context record count exceeds limit")
	}
	// Apply the same redaction boundary to source metadata, not only bodies.
	raw, err := json.Marshal(src)
	if err != nil {
		return SaveResult{}, err
	}
	if err := json.Unmarshal([]byte(redact.RedactString(string(raw))), &src); err != nil {
		return SaveResult{}, err
	}
	src.ID = sourceID(src)
	var result SaveResult
	err = store.WithWriteTx(ctx, s.DB, func(tx *sql.Tx) error {
		var err error
		result, err = s.saveTx(ctx, tx, runID, src, records, report)
		return err
	})
	if err != nil {
		return SaveResult{}, err
	}
	return result, nil
}

func (s Service) saveTx(ctx context.Context, tx *sql.Tx, runID string, src Source, records []Record, report Coverage) (SaveResult, error) {
	policy, err := s.capturePolicyForWrite(ctx, tx, runID)
	if err != nil {
		return SaveResult{}, err
	}
	objects := provenance.ObjectStore{DB: s.DB, Paths: s.Paths, Tx: tx}
	result := SaveResult{}
	report.CapturePolicy, report.Omissions = &policy, nil
	report.Counts.Stored, report.Counts.Duplicates = Number(0), Number(0)
	if report.PriorContext != nil {
		prior := *report.PriorContext
		report.PriorContext = &prior
		prior.Counts.Stored, prior.Counts.Duplicates = Number(0), Number(0)
		if prior.MissingFields == nil {
			prior.MissingFields = []string{}
		}
	}
	lastCreated := time.Time{}
	truncated := map[int64]bool{}
	intentRefs := map[string]*ContentRef{}
	var attachments *attachmentBudget
	for _, r := range records {
		if r.hookCapture != nil && digest(r.hookCapture.Policy) != digest(policy) {
			return SaveResult{}, fmt.Errorf("hook log capture policy differs from this run; import into a new run with matching capture settings")
		}
		if r.Key == "" || r.Sequence < 0 || r.SourceOrdinal < 0 || r.SourceOrdinal > MaxRecords || !validKind(r.Kind) {
			return SaveResult{}, fmt.Errorf("invalid context record identity or kind")
		}
		if r.NotebookRequest != nil && (!r.NotebookRequest.valid() || r.Kind != "tool_result" || !notebookTool(r.ToolName)) {
			return SaveResult{}, fmt.Errorf("invalid notebook tool request reference")
		}
		if r.BrowserOperation != nil && (!r.BrowserOperation.valid() || r.Kind != "tool_result" || !browserTool(r.ToolName)) {
			return SaveResult{}, fmt.Errorf("invalid browser tool operation reference")
		}
		counts := &report.Counts
		switch r.ExecutionScope {
		case "", CurrentExecution:
		case PriorContext:
			if report.PriorContext == nil || r.Sequence < report.PriorContext.FirstLine || r.Sequence > report.PriorContext.LastLine {
				return SaveResult{}, fmt.Errorf("prior context record is outside the retained range")
			}
			counts = &report.PriorContext.Counts
		default:
			return SaveResult{}, fmt.Errorf("invalid context execution scope")
		}
		if r.ExecutionScope == PriorContext && !policy.History {
			addCaptureOmission(&report, "history")
			continue
		}
		entry := Entry{
			SchemaVersion: SchemaVersion, RunID: runID, Source: src,
			SourceKey: r.Key, Sequence: r.Sequence, SourceOrdinal: r.SourceOrdinal, Kind: r.Kind,
			Role: r.Role, AgentID: r.AgentID, ToolCallID: r.ToolCallID, ToolName: r.ToolName, Status: r.Status,
			RecordedAt: r.RecordedAt, MissingFields: r.MissingFields,
			Content:          ContentRef{State: "unavailable", Reason: r.MissingReason},
			RawContent:       ContentRef{State: "unavailable", Reason: "source_not_recorded"},
			ExecutionScope:   r.ExecutionScope,
			SessionMetadata:  codexSessionMetadata(src, r),
			Notebook:         r.Notebook,
			NotebookRequest:  r.NotebookRequest,
			Browser:          r.Browser,
			BrowserOperation: r.BrowserOperation,
			CodexTerminal:    r.codexTerminal,
			CodexDispatch:    r.codexDispatch,
		}
		if r.codexDispatch != nil {
			entry.RawContent.Reason = "codex_routing_metadata_only"
		}
		if entry.AgentID == "" {
			entry.AgentID = src.AgentID
		}
		if r.Workdir != nil {
			entry.Source.Workdir = *r.Workdir
		}
		if r.ApplicationVersion != nil {
			entry.Source.ApplicationVersion = *r.ApplicationVersion
		}
		bodyToStore := r.Body
		var priorOmission *ContentRef
		if r.hookCapture != nil {
			priorOmission = r.hookCapture.omittedBody(r)
		}
		if priorOmission != nil {
			entry.Content = *priorOmission
			bodyToStore = nil
			addCaptureOmission(&report, r.Kind)
		} else if policy.omitBody(r) && r.Body != nil {
			entry.Content = omittedContent(r.Body, r.MediaType, "capture_policy", "parsed_content")
			bodyToStore = nil
			addCaptureOmission(&report, r.Kind)
		} else if r.Kind == "session" && !policy.SourceRecords && r.Body != nil {
			bodyToStore = coreSessionBody(src, r)
			if bodyToStore == nil {
				entry.Content = omittedContent(r.Body, r.MediaType, "capture_policy", "parsed_content")
			}
			if r.Body != nil && (bodyToStore == nil || *r.Body != *bodyToStore) {
				addCaptureOmission(&report, "session_details")
			}
		}
		if bodyToStore != nil {
			if len(*bodyToStore) > provenance.MaxTextContentBytes {
				entry.Content = ContentRef{State: "omitted", Reason: "capture_limit"}
				report.Status = Partial
				report.Issues = append(report.Issues, Issue{Code: "capture_limit", Line: r.Sequence, Field: "content", Scope: r.ExecutionScope})
			} else {
				body, err := objects.PutTextContent(provenance.TextContentInput{
					RunID: runID, SourceID: "context/" + src.ID + "/" + digest([]string{r.Key, r.Kind}),
					Text: *bodyToStore, MediaType: r.MediaType, Redacted: r.hookCapture.bodyRedacted(r.Kind),
				})
				if err != nil {
					return SaveResult{}, err
				}
				entry.Content = contentReference(body)
				if r.Kind == "session" && !policy.SourceRecords {
					entry.Content.Reason = "core_fields_only"
				}
			}
		} else if entry.Content.Reason == "" {
			entry.Content.Reason = "source_not_recorded"
		}
		if !policy.SourceRecords {
			if r.RawBody != nil {
				entry.RawContent = omittedContent(r.RawBody, "application/json", "capture_policy", "source_record")
				if r.hookCapture != nil && r.hookCapture.Raw != nil {
					entry.RawContent = *r.hookCapture.Raw
				}
				addCaptureOmission(&report, "source_records")
				key := digest(*r.RawBody)
				ref, seen := intentRefs[key]
				if !seen {
					body, err := coreIntentRecord(src, r.RawBody)
					if err != nil {
						ref = &ContentRef{State: "unavailable", Reason: "intent_projection_invalid"}
						report.Status = Partial
						report.Issues = append(report.Issues, Issue{Code: "intent_projection_invalid", Line: r.Sequence})
					} else if body != nil {
						if len(*body) > provenance.MaxTextContentBytes {
							ref = &ContentRef{State: "omitted", Reason: "capture_limit"}
							report.Status = Partial
							report.Issues = append(report.Issues, Issue{Code: "capture_limit", Line: r.Sequence, Field: "intent_content"})
						} else {
							stored, err := objects.PutTextContent(provenance.TextContentInput{RunID: runID,
								SourceID: fmt.Sprintf("context/%s/intent/%s", src.ID, key), Text: *body, MediaType: "application/json"})
							if err != nil {
								return SaveResult{}, err
							}
							value := contentReference(stored)
							value.Reason = "derived_intent_projection"
							ref = &value
						}
					}
					intentRefs[key] = ref
				}
				entry.IntentContent = ref
			}
		} else if r.RawBody != nil {
			if len(*r.RawBody) > provenance.MaxTextContentBytes {
				entry.RawContent = ContentRef{State: "omitted", Reason: "capture_limit"}
				report.Status = Partial
				report.Issues = append(report.Issues, Issue{Code: "capture_limit", Line: r.Sequence, Field: "raw_content", Scope: r.ExecutionScope})
			} else {
				upstreamRedacted := r.hookCapture != nil && r.hookCapture.Redacted
				raw, err := objects.PutTextContent(provenance.TextContentInput{RunID: runID,
					SourceID: fmt.Sprintf("context/%s/raw/%d", src.ID, r.Sequence), Text: *r.RawBody, MediaType: "application/json", Redacted: upstreamRedacted})
				if err != nil {
					return SaveResult{}, err
				}
				entry.RawContent = contentReference(raw)
				entry.RawContent.Reason = r.rawProjection
			}
		}
		intentLimited := entry.IntentContent != nil && entry.IntentContent.Reason == "capture_limit"
		if len(r.Attachments) > 32 {
			return SaveResult{}, fmt.Errorf("record attachment count exceeds limit")
		}
		for _, input := range r.Attachments {
			if attachments == nil {
				attachments, err = loadAttachmentBudget(ctx, tx, runID)
				if err != nil {
					return SaveResult{}, err
				}
			}
			attachment, err := attachments.save(ctx, objects, runID, input, policy.RetainAttachments())
			if err != nil {
				return SaveResult{}, err
			}
			entry.Attachments = append(entry.Attachments, attachment)
			if attachment.State != "stored" {
				if attachment.Reason == "capture_policy" {
					addCaptureOmission(&report, "attachments")
				} else {
					report.Status = Partial
					report.Issues = append(report.Issues, Issue{Code: attachment.Reason, Line: r.Sequence, Field: "attachments", Scope: r.ExecutionScope})
				}
			}
		}
		if (entry.Content.Reason == "capture_limit" || entry.RawContent.Reason == "capture_limit" || intentLimited) && !truncated[r.Sequence] {
			if counts.Truncated == nil {
				counts.Truncated = Number(0)
			}
			if r.Status != "source_truncated" {
				*counts.Truncated++
			}
			truncated[r.Sequence] = true
		}
		payload, err := entryPayload(entry)
		if err != nil {
			return SaveResult{}, err
		}
		// Keep searchable columns identical to the redacted evidence payload.
		safe, err := json.Marshal(payload)
		if err != nil {
			return SaveResult{}, err
		}
		if err := json.Unmarshal(safe, &entry); err != nil {
			return SaveResult{}, err
		}
		entry.ID = "context-" + digest(payload)
		payload["id"] = entry.ID
		var existing int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_context_entries WHERE run_id = ? AND id = ?`, runID, entry.ID).Scan(&existing); err != nil {
			return SaveResult{}, err
		}
		if existing != 0 {
			result.Duplicates++
			*counts.Duplicates++
			continue
		}
		parents := []string{}
		if entry.Content.Ref != "" {
			parents = append(parents, entry.Content.Ref)
		}
		if entry.RawContent.Ref != "" {
			parents = append(parents, entry.RawContent.Ref)
		}
		if entry.IntentContent != nil && entry.IntentContent.Ref != "" {
			parents = append(parents, entry.IntentContent.Ref)
		}
		for _, attachment := range entry.Attachments {
			if attachment.Ref != "" {
				parents = append(parents, attachment.Ref)
			}
		}
		obj, err := objects.PutExternalObject(provenance.ExternalObjectInput{
			Type: "agent_context", SourceID: entry.ID, RunID: runID, Payload: payload, Parents: parents,
		})
		if err != nil {
			return SaveResult{}, err
		}
		// Import order breaks ties between revisions of the same physical row.
		// This is storage time, never a substitute for the source event time.
		created := time.Now().UTC()
		if !created.After(lastCreated) {
			created = lastCreated.Add(time.Nanosecond)
		}
		lastCreated = created
		_, err = tx.ExecContext(ctx, `INSERT INTO agent_context_entries
			(id, run_id, source_id, session_id, parent_session_id, agent_id, source_key,
			source_sequence, source_ordinal, kind, role, tool_call_id, tool_name, status, recorded_at,
			object_hash, content_ref, parser_version, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			entry.ID, runID, src.ID, src.SessionID, src.ParentSessionID, entry.AgentID, entry.SourceKey,
			entry.Sequence, entry.SourceOrdinal, entry.Kind, entry.Role, entry.ToolCallID, entry.ToolName, entry.Status, entry.RecordedAt,
			obj.Hash, entry.Content.Ref, src.ParserVersion, created.Format("2006-01-02T15:04:05.000000000Z"))
		if err != nil {
			return SaveResult{}, err
		}
		result.Stored++
		*counts.Stored++
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	report.SchemaVersion, report.RunID, report.Source = SchemaVersion, runID, src
	if report.ObservedAt == "" {
		report.ObservedAt = now
	} else if t, err := time.Parse(time.RFC3339Nano, report.ObservedAt); err != nil {
		return SaveResult{}, fmt.Errorf("invalid report observation time")
	} else {
		report.ObservedAt = t.UTC().Format("2006-01-02T15:04:05.000000000Z")
	}
	if report.Issues == nil {
		report.Issues = []Issue{}
	}
	if len(report.Issues) > 100 {
		report.Issues = append(report.Issues[:99], Issue{Code: "diagnostic_limit"})
	}
	if report.MissingFields == nil {
		report.MissingFields = []string{}
	}
	report.ID, report.ObjectHash = "", ""
	report.ID = "coverage-" + digest(report)
	payload, err := mapPayload(report)
	if err != nil {
		return SaveResult{}, err
	}
	obj, err := objects.PutExternalObject(provenance.ExternalObjectInput{
		Type: "agent_context_coverage", SourceID: report.ID, RunID: runID, Payload: payload,
	})
	if err != nil {
		return SaveResult{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO agent_context_reports
		(id, run_id, source_id, harness, session_id, status, object_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, report.ID, runID, src.ID, src.Harness,
		src.SessionID, report.Status, obj.Hash, report.ObservedAt)
	if err != nil {
		return SaveResult{}, err
	}
	report.ObjectHash = obj.Hash
	result.Coverage = report
	return result, nil
}

func mapPayload(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	err = json.Unmarshal([]byte(redact.RedactString(string(raw))), &payload)
	return payload, err
}

func entryPayload(e Entry) (map[string]any, error) {
	e.ID, e.ObjectHash, e.CreatedAt = "", "", ""
	return mapPayload(e)
}

func validKind(kind string) bool {
	switch kind {
	case "message", "tool_call", "tool_result", "task", "configuration", "approval", "session":
		return true
	default:
		return false
	}
}

func validStatus(status Status) bool {
	switch status {
	case Disabled, NoInput, Empty, OK, Partial, Failed, Ambiguous, LegacyNotRecorded:
		return true
	default:
		return false
	}
}

func normalizedTime(value string) string {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return ""
}

func cleanIdentifier(value string) string { return strings.TrimSpace(redact.RedactString(value)) }
