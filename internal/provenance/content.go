package provenance

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/byteyellow/agentprovenance/internal/contentread"
	"github.com/byteyellow/agentprovenance/internal/redact"
)

var ErrContentRange = contentread.ErrContentRange
var ErrTextContentLimit = errors.New("text content exceeds capture limit")

const (
	MaxTextContentBytes = contentread.MaxTextContentBytes
	TextChunkBytes      = contentread.TextChunkBytes
	MaxContentPageBytes = contentread.MaxContentPageBytes
	textContentSchema   = contentread.TextContentSchema
)

type TextChunk = contentread.TextChunk
type TextManifest = contentread.TextManifest

type TextContentInput struct {
	RunID     string
	SourceID  string
	MediaType string
	Text      string
	// Redacted preserves an upstream redaction marker; local masking still runs.
	Redacted bool
	// MaxBytes optionally narrows the source and redacted-byte budget.
	MaxBytes int64
}

type TextContent struct {
	Ref string `json:"ref"`
	TextManifest
}

type ContentPage = contentread.ContentPage
type contentObjectReader = contentread.ObjectReader
type contentLookupError = contentread.LookupError

func readContentObject(db contentObjectReader, runID, ref string, target any) error {
	return contentread.ReadObject(db, runID, ref, target)
}

// PutTextContent masks the whole bounded value before splitting, so a secret
// spanning a chunk boundary cannot evade redaction. Chunks use existing signed
// provenance objects and remain below the historical bundle inline limit.
func (s ObjectStore) PutTextContent(input TextContentInput) (TextContent, error) {
	limit := int64(MaxTextContentBytes)
	if input.MaxBytes < 0 {
		return TextContent{}, fmt.Errorf("invalid text content budget")
	}
	if input.MaxBytes > 0 && input.MaxBytes < limit {
		limit = input.MaxBytes
	}
	if int64(len(input.Text)) > limit {
		return TextContent{}, fmt.Errorf("%w (%d bytes)", ErrTextContentLimit, limit)
	}
	if !utf8.ValidString(input.Text) {
		return TextContent{}, fmt.Errorf("text content is not UTF-8")
	}
	text, changed := redactText(input.Text, 0)
	if int64(len(text)) > limit {
		return TextContent{}, fmt.Errorf("%w after redaction (%d bytes)", ErrTextContentLimit, limit)
	}
	if input.MediaType == "" {
		input.MediaType = "text/plain; charset=utf-8"
	}
	sum := sha256.Sum256([]byte(text))
	manifest := TextManifest{
		SchemaVersion: textContentSchema, Bytes: int64(len(text)),
		SHA256: hex.EncodeToString(sum[:]), MediaType: input.MediaType,
		Redacted: changed || input.Redacted, Chunks: []TextChunk{},
	}
	for pos := 0; pos < len(text); {
		end := pos + TextChunkBytes
		if end > len(text) {
			end = len(text)
		}
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		part, err := s.PutExternalObject(ExternalObjectInput{
			Type: "text_chunk", RunID: input.RunID,
			SourceID: fmt.Sprintf("%s/chunk/%d", input.SourceID, len(manifest.Chunks)),
			Payload:  map[string]any{"kind": "text_chunk", "content": text[pos:end]},
		})
		if err != nil {
			return TextContent{}, err
		}
		manifest.Chunks = append(manifest.Chunks, TextChunk{Ref: part.Hash, Bytes: int64(end - pos)})
		pos = end
	}
	parents := make([]string, len(manifest.Chunks))
	for i, part := range manifest.Chunks {
		parents[i] = part.Ref
	}
	obj, err := s.PutExternalObject(ExternalObjectInput{
		Type: "text_content", RunID: input.RunID, SourceID: input.SourceID + "/content",
		Parents: parents, Payload: map[string]any{"kind": "stored_text", "text_manifest": manifest},
	})
	if err != nil {
		return TextContent{}, err
	}
	return TextContent{Ref: obj.Hash, TextManifest: manifest}, nil
}

// RedactText applies the same JSON-aware masking as saved content, before an
// upstream capture writes its own durable copy.
func RedactText(input string) (string, bool) {
	return redactText(input, 0)
}

// Decode JSON string escapes before matching credentials, including JSON tool
// arguments nested inside string values. Unchanged input keeps its source bytes.
func redactText(input string, depth int) (string, bool) {
	result, changed := redact.Redact(input)
	if depth >= 8 || !json.Valid([]byte(result)) {
		return result, changed
	}
	decoder := json.NewDecoder(bytes.NewBufferString(result))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return result, changed
	}
	modified := false
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			s, yes := redactText(x, depth+1)
			modified = modified || yes
			return s
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for key, val := range x {
				x[key] = walk(val)
			}
		}
		return v
	}
	value = walk(value)
	raw, err := json.Marshal(value)
	if err == nil {
		canonical, masked := redact.Redact(string(raw))
		if modified || masked {
			return canonical, true
		}
	}
	return result, changed
}

// VerifyTextContent validates the whole redacted byte stream, not just the
// manifest's own object hash. Reads remain page-bounded for large transcripts.
func VerifyTextContent(db *sql.DB, runID, ref string) error {
	hash := sha256.New()
	for offset := int64(0); ; {
		page, err := ReadTextContentPage(db, runID, ref, offset, MaxContentPageBytes)
		if err != nil {
			return err
		}
		_, _ = io.WriteString(hash, page.Content)
		if !page.HasMore {
			if hex.EncodeToString(hash.Sum(nil)) != page.SHA256 {
				return fmt.Errorf("text content digest mismatch")
			}
			return nil
		}
		if page.NextOffset <= offset {
			return fmt.Errorf("text content page did not advance")
		}
		offset = page.NextOffset
	}
}

// ReadTextContentPage uses run-scoped, hash-checked stored bytes.
func ReadTextContentPage(db contentread.ObjectReader, runID, ref string, offset, limit int64) (ContentPage, error) {
	return contentread.ReadTextContentPage(db, runID, ref, offset, limit)
}

// ReadObjectPayload reads only the payload of a hash-checked object in the run.
func ReadObjectPayload(db contentread.ObjectReader, runID, ref string, target any) error {
	return contentread.ReadObjectPayload(db, runID, ref, target)
}
