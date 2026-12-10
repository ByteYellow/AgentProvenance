package contentread

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

var ErrContentRange = errors.New("invalid content page range")

const (
	MaxTextContentBytes = 32 << 20
	TextChunkBytes      = 128 << 10
	MaxContentPageBytes = 256 << 10
	TextContentSchema   = "agentprovenance.text_content/v1"
)

type TextChunk struct {
	Ref   string `json:"ref"`
	Bytes int64  `json:"bytes"`
}

type TextManifest struct {
	SchemaVersion string      `json:"schema_version"`
	Bytes         int64       `json:"bytes"`
	SHA256        string      `json:"sha256"`
	MediaType     string      `json:"media_type"`
	Redacted      bool        `json:"redacted"`
	Chunks        []TextChunk `json:"chunks"`
}

type ContentPage struct {
	SchemaVersion string `json:"schema_version"`
	RunID         string `json:"run_id"`
	Ref           string `json:"ref"`
	Content       string `json:"content"`
	MediaType     string `json:"media_type"`
	Offset        int64  `json:"offset"`
	NextOffset    int64  `json:"next_offset"`
	TotalBytes    int64  `json:"total_bytes"`
	HasMore       bool   `json:"has_more"`
	SHA256        string `json:"sha256"`
	Redacted      bool   `json:"redacted"`
}

// ReadTextContentPage uses run-scoped, hash-checked stored bytes, never a source
// transcript or a current workspace file. Offsets count redacted UTF-8 bytes.
func ReadTextContentPage(db ObjectReader, runID, ref string, offset, limit int64) (ContentPage, error) {
	var manifestObject struct {
		Payload struct {
			Kind     string       `json:"kind"`
			Manifest TextManifest `json:"text_manifest"`
		} `json:"payload"`
	}
	if err := ReadObject(db, runID, ref, &manifestObject); err != nil {
		return ContentPage{}, err
	}
	m := manifestObject.Payload.Manifest
	if manifestObject.Payload.Kind != "stored_text" || m.SchemaVersion != TextContentSchema {
		return ContentPage{}, fmt.Errorf("unsupported text content manifest")
	}
	if m.Bytes < 0 || m.Bytes > MaxTextContentBytes || len(m.Chunks) > MaxTextContentBytes/(TextChunkBytes-utf8.UTFMax)+1 {
		return ContentPage{}, fmt.Errorf("invalid text content size")
	}
	var total int64
	for _, part := range m.Chunks {
		if part.Bytes <= 0 || part.Bytes > TextChunkBytes {
			return ContentPage{}, fmt.Errorf("invalid text chunk size")
		}
		total += part.Bytes
	}
	if total != m.Bytes {
		return ContentPage{}, fmt.Errorf("invalid text content length")
	}
	if offset < 0 || offset > m.Bytes {
		return ContentPage{}, fmt.Errorf("%w: offset exceeds stored content", ErrContentRange)
	}
	if limit <= 0 {
		limit = 64 << 10
	}
	if limit > MaxContentPageBytes {
		limit = MaxContentPageBytes
	}
	if limit < utf8.UTFMax {
		limit = utf8.UTFMax
	}
	end := offset + limit
	if end > m.Bytes {
		end = m.Bytes
	}
	var out strings.Builder
	var pos int64
	for _, part := range m.Chunks {
		next := pos + part.Bytes
		if next > offset && pos < end {
			var chunk struct {
				Payload struct {
					Kind    string `json:"kind"`
					Content string `json:"content"`
				} `json:"payload"`
			}
			if err := ReadObject(db, runID, part.Ref, &chunk); err != nil {
				return ContentPage{}, err
			}
			text := chunk.Payload.Content
			if chunk.Payload.Kind != "text_chunk" || int64(len(text)) != part.Bytes || !utf8.ValidString(text) {
				return ContentPage{}, fmt.Errorf("invalid stored text chunk")
			}
			start, stop := int64(0), part.Bytes
			if offset > pos {
				start = offset - pos
			}
			if start < part.Bytes && !utf8.RuneStart(text[start]) {
				return ContentPage{}, fmt.Errorf("%w: offset is not a UTF-8 boundary", ErrContentRange)
			}
			if end < next {
				stop = end - pos
				for stop > start && !utf8.RuneStart(text[stop]) {
					stop--
				}
			}
			out.WriteString(text[start:stop])
		}
		pos = next
		if pos >= end {
			break
		}
	}
	page := ContentPage{
		SchemaVersion: "agentprovenance.content_page/v1", RunID: runID, Ref: ref,
		Content: out.String(), MediaType: m.MediaType, Offset: offset,
		NextOffset: offset + int64(out.Len()), TotalBytes: m.Bytes, SHA256: m.SHA256, Redacted: m.Redacted,
	}
	page.HasMore = page.NextOffset < m.Bytes
	return page, nil
}

type ObjectReader interface {
	QueryRow(string, ...any) *sql.Row
}

type LookupError struct{ err error }

func (e *LookupError) Error() string { return "stored content lookup: " + e.err.Error() }
func (e *LookupError) Unwrap() error { return e.err }

func ReadObject(db ObjectReader, runID, ref string, target any) error {
	if runID == "" || !strings.HasPrefix(ref, "sha256:") {
		return fmt.Errorf("run id and content hash are required")
	}
	var path string
	if err := db.QueryRow(`SELECT path FROM provenance_objects WHERE run_id = ? AND hash = ?`, runID, ref).Scan(&path); err != nil {
		return &LookupError{err: err}
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("stored content is not a readable regular object")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("stored content is unavailable: %w", err)
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("stored content is not a regular object")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil {
		return err
	}
	if len(raw) > 2<<20 {
		return fmt.Errorf("stored content object exceeds read limit")
	}
	sum := sha256.Sum256(raw)
	if "sha256:"+hex.EncodeToString(sum[:]) != ref {
		return fmt.Errorf("stored content hash mismatch")
	}
	var envelope struct {
		Schema string `json:"schema"`
		RunID  string `json:"run_id"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "agentprov.provenance.object.v1" || envelope.RunID != runID {
		return fmt.Errorf("stored content schema or run mismatch")
	}
	return json.Unmarshal(raw, target)
}

// ReadObjectPayload loads a small registered object's payload. Large text lives
// in independently bounded chunks and must use ReadTextContentPage instead.
func ReadObjectPayload(db ObjectReader, runID, ref string, target any) error {
	var obj struct {
		Schema  string          `json:"schema"`
		RunID   string          `json:"run_id"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := ReadObject(db, runID, ref, &obj); err != nil {
		return err
	}
	if obj.Schema != "agentprov.provenance.object.v1" || obj.RunID != runID {
		return fmt.Errorf("stored object schema or run mismatch")
	}
	return json.Unmarshal(obj.Payload, target)
}
