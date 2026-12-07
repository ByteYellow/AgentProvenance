package sensor

import (
	"bytes"
	_ "embed"
	"encoding/base64"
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
const frameSuffix = `"}`

var workspaceEncoder = sync.OnceValues(func() (*zstd.Encoder, error) {
	return zstd.NewWriter(nil, zstd.WithEncoderDictRaw(workspaceDictionaryID, workspaceDictionary),
		zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderCRC(true), zstd.WithSingleSegment(true), zstd.WithWindowSize(workspaceFrameLimit))
})
var workspaceDecoder = sync.OnceValues(func() (*zstd.Decoder, error) {
	return zstd.NewReader(nil, zstd.WithDecoderDictRaw(workspaceDictionaryID, workspaceDictionary),
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(workspaceFrameLimit), zstd.WithDecodeAllCapLimit(true))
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
	compressed := enc.EncodeAll(row, nil)
	size := len(framePrefix) + base64.RawStdEncoding.EncodedLen(len(compressed)) + len(frameSuffix)
	if size >= len(row) {
		return row, nil
	}
	out := make([]byte, 0, size)
	out = append(out, framePrefix...)
	out = base64.RawStdEncoding.AppendEncode(out, compressed)
	return append(out, frameSuffix...), nil
}

// UnpackWorkspaceRow decodes one complete frame, never nested data. Callers
// apply the same schema, scope, redaction and admission checks as legacy rows.
func UnpackWorkspaceRow(row []byte) ([]byte, error) {
	row = bytes.TrimSpace(row)
	if !bytes.HasPrefix(row, []byte(framePrefix)) {
		return row, nil
	}
	bad := errors.New("invalid compact workspace frame")
	if len(row) > workspaceFrameLimit || !bytes.HasSuffix(row, []byte(frameSuffix)) {
		return nil, bad
	}
	data, err := base64.RawStdEncoding.Strict().AppendDecode(nil, row[len(framePrefix):len(row)-len(frameSuffix)])
	if err != nil {
		return nil, bad
	}
	var h zstd.Header
	if h.Decode(data) != nil || h.DictionaryID != workspaceDictionaryID || !h.HasCheckSum || !h.HasFCS || h.FrameContentSize == 0 || h.FrameContentSize > workspaceFrameLimit {
		return nil, bad
	}
	dec, err := workspaceDecoder()
	if err != nil {
		return nil, err
	}
	dst, err := dec.DecodeAll(data, make([]byte, 0, int(h.FrameContentSize)))
	if err != nil || len(dst) != int(h.FrameContentSize) || dst[0] != '{' || bytes.HasPrefix(dst, []byte(framePrefix)) {
		return nil, bad
	}
	return dst, nil
}
