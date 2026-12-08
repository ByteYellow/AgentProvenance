package sensor

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A frame is self-contained: h holds constant fields, c one vector per
// varying field. No identity, timestamp or errno is inferred from a neighbor.
type workspaceColumns[H, C any] struct {
	N    int          `json:"n"`
	Head map[string]H `json:"h"`
	Cols map[string]C `json:"c"`
}

func packWorkspaceColumns(rows []map[string]any) ([]byte, error) {
	n := len(rows)
	if n < 2 || n > WorkspaceBatchLimit {
		return nil, errors.New("invalid workspace column count")
	}
	b := workspaceColumns[any, []any]{n, make(map[string]any), make(map[string][]any)}
	for _, row := range rows {
		for k, v := range row {
			if _, ok := b.Head[k]; ok {
				continue
			}
			if _, ok := b.Cols[k]; ok {
				continue
			}
			equal := v == nil || reflect.TypeOf(v).Comparable()
			present := true
			for _, other := range rows {
				w, ok := other[k]
				present = present && ok
				equal = equal && ok && w == v
			}
			if equal {
				b.Head[k] = v
				continue
			}
			vec := make([]any, n+1)
			if !present {
				// [] means absent; [null] is a present null.
				vec[0] = "o"
				for i, r := range rows {
					if x, ok := r[k]; ok {
						vec[i+1] = [1]any{x}
					} else {
						vec[i+1] = [0]any{}
					}
				}
			} else if !encodeColumnDelta(vec, k, rows) {
				if prefixed := encodeColumnPrefix(k, rows); prefixed != nil {
					vec = prefixed
				} else {
					vec[0] = "v"
					for i, r := range rows {
						vec[i+1] = r[k]
					}
				}
			}
			b.Cols[k] = vec
		}
	}
	payload, err := json.Marshal(b)
	if err != nil || len(payload) > workspaceFrameLimit {
		return nil, errors.New("invalid workspace column payload")
	}
	enc, err := batchEncoder()
	if err != nil {
		return nil, err
	}
	return encodeWorkspaceFrame(payload, columnPrefix, enc), nil
}

func encodeColumnDelta(vec []any, k string, rows []map[string]any) bool {
	switch k {
	case "monotonic_ns", "syscall_start_ns", "syscall_duration_ns", "workspace_file_inode", "workspace_parent_inode":
	default:
		return false
	}
	var prev uint64
	for i, row := range rows {
		s, ok := row[k].(string)
		if !ok || s == "" || (len(s) > 1 && s[0] == '0') {
			return false
		}
		now, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return false
		}
		if i == 0 {
			vec[0], vec[1] = "d", s
		} else {
			d := int64(now - prev)
			if (d < 0) != (now < prev) {
				return false
			}
			vec[i+1] = d
		}
		prev = now
	}
	return true
}

func encodeColumnPrefix(k string, rows []map[string]any) []any {
	switch k {
	case "path", "workspace_relative_path", "operation_id", "timestamp", "process_instance_id", "thread_instance_id":
	default:
		return nil
	}
	p, ok := rows[0][k].(string)
	if !ok {
		return nil
	}
	for _, r := range rows[1:] {
		s, ok := r[k].(string)
		if !ok {
			return nil
		}
		i := 0
		for i < len(p) && i < len(s) && p[i] == s[i] {
			i++
		}
		p = p[:i]
	}
	for len(p) > 0 && !utf8.ValidString(p) {
		p = p[:len(p)-1]
	}
	if len(p) < 4 {
		return nil
	}
	// Prefix vectors have two header elements instead of one.
	vec := make([]any, len(rows)+2)
	vec[0], vec[1] = "p", p
	for i, r := range rows {
		vec[i+2] = strings.TrimPrefix(r[k].(string), p)
	}
	return vec
}

func expandWorkspaceColumns(raw []byte) ([][]byte, error) {
	var b workspaceColumns[json.RawMessage, []json.RawMessage]
	bad := errors.New("invalid workspace columns")
	if json.Unmarshal(raw, &b) != nil || b.N < 2 || b.N > WorkspaceBatchLimit || b.Head == nil || b.Cols == nil {
		return nil, bad
	}
	records := make([]map[string]json.RawMessage, b.N)
	for i := range records {
		records[i] = make(map[string]json.RawMessage, len(b.Head)+len(b.Cols))
		for k, v := range b.Head {
			records[i][k] = v
		}
	}
	for k, vec := range b.Cols {
		if _, exists := b.Head[k]; exists || len(vec) == 0 {
			return nil, bad
		}
		var prefix string
		mode := string(vec[0])
		if mode == `"p"` {
			if len(vec) != b.N+2 || len(vec[1]) == 0 || vec[1][0] != '"' || json.Unmarshal(vec[1], &prefix) != nil {
				return nil, bad
			}
			vec = vec[1:]
		}
		if len(vec) != b.N+1 {
			return nil, bad
		}
		var prev uint64
		for i, cell := range vec[1:] {
			value := cell
			switch mode {
			case `"v"`:
			case `"o"`:
				var opt []json.RawMessage
				if len(cell) == 0 || cell[0] != '[' || json.Unmarshal(cell, &opt) != nil || len(opt) > 1 {
					return nil, bad
				}
				if len(opt) == 0 {
					continue
				}
				value = opt[0]
			case `"p"`:
				var s string
				if len(cell) == 0 || cell[0] != '"' || json.Unmarshal(cell, &s) != nil {
					return nil, bad
				}
				value, _ = json.Marshal(prefix + s)
			case `"d"`:
				if i == 0 {
					var s string
					if json.Unmarshal(cell, &s) != nil {
						return nil, bad
					}
					x, err := strconv.ParseUint(s, 10, 64)
					if err != nil || strconv.FormatUint(x, 10) != s {
						return nil, bad
					}
					prev = x
				} else {
					d, err := strconv.ParseInt(string(cell), 10, 64)
					x := prev + uint64(d)
					if err != nil || (d < 0) != (x < prev) {
						return nil, bad
					}
					prev = x
					value = strconv.AppendUint([]byte{'"'}, x, 10)
					value = append(value, '"')
				}
			default:
				return nil, bad
			}
			records[i][k] = value
		}
	}
	var total int
	rows := make([][]byte, b.N)
	for i, r := range records {
		row, err := json.Marshal(r)
		if err != nil || total+len(row) > workspaceFrameLimit {
			return nil, bad
		}
		rows[i], total = row, total+len(row)+1
	}
	return rows, nil
}
