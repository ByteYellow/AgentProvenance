package sensor

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Static vocabulary only. Each line is restartable and can be selected without
// exposing another row's dictionary or relying on a prior clock sample.
//
//go:embed workspace_v1.dict
var workspaceDictionary []byte

// Raw-content dictionaries have no embedded Zstandard ID. The envelope
// version selects this exact dictionary for both Go and libzstd decoders.
const workspaceDictionaryID = 0
const workspaceFrameLimit = 64 << 10
const framePrefix = `{"agentprov.workspace_frame/v1":"`
const batchPrefix = `{"agentprov.workspace_batch/v1":"`
const columnPrefix = `{"agentprov.workspace_batch/v2":"`
const frameSuffix = `"}`
const WorkspaceBatchLimit = 16

var workspaceEncoder = sync.OnceValues(func() (*zstd.Encoder, error) {
	return zstd.NewWriter(nil, zstd.WithEncoderDictRaw(workspaceDictionaryID, workspaceDictionary),
		zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderCRC(true), zstd.WithSingleSegment(true), zstd.WithWindowSize(workspaceFrameLimit))
})
var workspaceDecoder = sync.OnceValues(func() (*zstd.Decoder, error) {
	return zstd.NewReader(nil, zstd.WithDecoderDictRaw(workspaceDictionaryID, workspaceDictionary),
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(workspaceFrameLimit), zstd.WithDecodeAllCapLimit(true))
})

// A batch carries its own vocabulary, so a reader only needs a Zstd decoder.
var batchEncoder = sync.OnceValues(func() (*zstd.Encoder, error) {
	return zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderCRC(true), zstd.WithSingleSegment(true), zstd.WithWindowSize(workspaceFrameLimit))
})
var batchDecoder = sync.OnceValues(func() (*zstd.Decoder, error) {
	return zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(workspaceFrameLimit),
		zstd.WithDecodeAllCapLimit(true))
})

// PackWorkspaceRow falls back to the original JSON if packing adds bytes.
func PackWorkspaceRow(row []byte) ([]byte, error) {
	if len(row) > workspaceFrameLimit || len(row) < 128 {
		return row, nil
	}
	enc, err := workspaceEncoder()
	if err != nil {
		return row, err
	}
	frame := encodeWorkspaceFrame(row, framePrefix, enc)
	if len(frame) >= len(row) {
		return row, nil
	}
	return frame, nil
}

func encodeWorkspaceFrame(row []byte, prefix string, enc *zstd.Encoder) []byte {
	compressed := enc.EncodeAll(row, nil)
	size := len(prefix) + base64.RawStdEncoding.EncodedLen(len(compressed)) + len(frameSuffix)
	out := make([]byte, 0, size)
	out = append(out, prefix...)
	out = base64.RawStdEncoding.AppendEncode(out, compressed)
	return append(out, frameSuffix...)
}

// UnpackWorkspaceRow decodes one complete frame, never nested data. Callers
// apply the same schema, scope, redaction and admission checks as legacy rows.
func UnpackWorkspaceRow(row []byte) ([]byte, error) {
	row = bytes.TrimSpace(row)
	if !bytes.HasPrefix(row, []byte(framePrefix)) {
		return row, nil
	}
	return decodeWorkspaceFrame(row, framePrefix, workspaceDecoder)
}

func decodeWorkspaceFrame(row []byte, prefix string, decoder func() (*zstd.Decoder, error)) ([]byte, error) {
	bad := errors.New("invalid compact workspace frame")
	if len(row) > workspaceFrameLimit || len(row) <= len(prefix)+len(frameSuffix) || !bytes.HasSuffix(row, []byte(frameSuffix)) {
		return nil, bad
	}
	data, err := base64.RawStdEncoding.Strict().AppendDecode(nil, row[len(prefix):len(row)-len(frameSuffix)])
	if err != nil {
		return nil, bad
	}
	var h zstd.Header
	if h.Decode(data) != nil || h.DictionaryID != workspaceDictionaryID || !h.HasCheckSum || !h.HasFCS || h.FrameContentSize == 0 || h.FrameContentSize > workspaceFrameLimit {
		return nil, bad
	}
	dec, err := decoder()
	if err != nil {
		return nil, err
	}
	dst, err := dec.DecodeAll(data, make([]byte, 0, int(h.FrameContentSize)))
	if err != nil || len(dst) != int(h.FrameContentSize) || dst[0] != '{' ||
		bytes.HasPrefix(dst, []byte(framePrefix)) || bytes.HasPrefix(dst, []byte(batchPrefix)) || bytes.HasPrefix(dst, []byte(columnPrefix)) {
		return nil, bad
	}
	return dst, nil
}

// PackWorkspaceBatch encodes complete, already privacy-filtered sensor rows.
// The wire representation is one checksummed frame of newline-separated JSON.
func PackWorkspaceBatch(rows [][]byte) ([]byte, error) {
	if len(rows) < 2 || len(rows) > WorkspaceBatchLimit {
		return nil, errors.New("invalid workspace batch length")
	}
	raw := bytes.Join(rows, []byte{'\n'})
	if len(raw) > workspaceFrameLimit {
		return nil, errors.New("workspace batch exceeds frame limit")
	}
	enc, err := batchEncoder()
	if err != nil {
		return nil, err
	}
	out := encodeWorkspaceFrame(raw, batchPrefix, enc)
	if len(out) > workspaceFrameLimit {
		return nil, errors.New("encoded workspace batch exceeds frame limit")
	}
	return out, nil
}

// ExpandWorkspaceBatch returns nil for single rows, including legacy frames.
// Validate the whole envelope before exposing the first member. The normal
// input mapper still validates and assigns each individual observation.
func ExpandWorkspaceBatch(line []byte) ([][]byte, error) {
	line = bytes.TrimSpace(line)
	if bytes.HasPrefix(line, []byte(columnPrefix)) {
		raw, err := decodeWorkspaceFrame(line, columnPrefix, batchDecoder)
		if err != nil {
			return nil, err
		}
		rows, err := expandWorkspaceColumns(raw)
		if err != nil {
			return nil, err
		}
		return validateWorkspaceMembers(rows, true)
	}
	if !bytes.HasPrefix(line, []byte(batchPrefix)) {
		return nil, nil
	}
	raw, err := decodeWorkspaceFrame(line, batchPrefix, batchDecoder)
	if err != nil {
		return nil, err
	}
	rows := bytes.SplitN(raw, []byte{'\n'}, WorkspaceBatchLimit+1)
	if len(rows) < 2 || len(rows) > WorkspaceBatchLimit {
		return nil, errors.New("invalid workspace batch length")
	}
	return validateWorkspaceMembers(rows, false)
}

func validateWorkspaceMembers(rows [][]byte, columns bool) ([][]byte, error) {
	type scope struct {
		Run    string `json:"workspace_capture_run_id"`
		Root   string `json:"workspace_root_inode"`
		Mount  uint32 `json:"workspace_mount_id"`
		Cgroup string `json:"cgroup_id"`
		Host   string `json:"host_id"`
		Boot   string `json:"boot_id"`
		Parent string `json:"parent_process_instance_id"`
		Kind   string `json:"workspace_object_type"`
	}
	type member struct {
		scope
		PID             uint32 `json:"pid"`
		Birth           string `json:"process_start_ns"`
		Capture         string `json:"workspace_capture"`
		Source          string `json:"source"`
		Event           string `json:"event_type"`
		PathObservation string `json:"path_observation"`
		ParentInode     string `json:"workspace_parent_inode"`
		Result          int64  `json:"syscall_result"`
		Errno           int64  `json:"errno"`
	}
	var first member
	var firstMissing bool
	for i, row := range rows {
		var m member
		if json.Unmarshal(row, &m) != nil || m.Source != "agentprov_ebpf" || m.PID == 0 || m.Birth == "" {
			return nil, errors.New("invalid or mixed workspace batch")
		}
		missing := columns && (m.Capture == WorkspaceMissingSchema || m.Capture == WorkspacePathSchema) && m.Event == "syscall_result" &&
			m.Result == -2 && m.Errno == 2 && m.Kind == "" && m.ParentInode != "" && m.PathObservation == "failed_final_lookup_verified_parent"
		if !missing && (!((m.Capture == WorkspaceOpenSchema && m.Event == "file_open") || (m.Capture == WorkspacePathSchema && m.Event == "syscall_result")) ||
			(m.Kind != "directory" && m.Kind != "regular_file")) {
			return nil, errors.New("invalid or mixed workspace batch")
		}
		if i == 0 {
			first = m
			firstMissing = missing
		} else if missing != firstMissing || m.scope != first.scope || ((m.PID != first.PID || m.Birth != first.Birth) && (m.Kind != "directory" || m.Parent == "")) {
			return nil, errors.New("mixed workspace batch scope")
		}
	}
	return rows, nil
}
