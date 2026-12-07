// Package execproof checks bounded command equality, not the authenticity of
// the collector or the identity of the caller.
package execproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	prefix        = "installed-v1:"
	scriptPrefix  = "script-operand-v1:"
	partialPrefix = "script-operand-partial-v1:"
)

func IsPartialScript(s string) bool { return strings.HasPrefix(s, partialPrefix) }
func IsScript(s string) bool        { return strings.HasPrefix(s, scriptPrefix) || IsPartialScript(s) }

func Valid(s string) bool {
	tag := prefix
	if IsPartialScript(s) {
		tag = partialPrefix
	} else if IsScript(s) {
		tag = scriptPrefix
	}
	if !strings.HasPrefix(s, tag) || len(s) != len(tag)+sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s[len(tag):])
	return err == nil
}

// Commit accepts only the exact projection of the installed NUL-delimited
// vector onto the original 31-byte entry prefixes. Missing slots, invalid
// encodings, interpreter rewrites and incomplete reads get no commitment.
func Commit(instance string, observed []string, wire []byte) string {
	return commit(instance, observed, wire, "", false)
}

func commit(instance string, observed []string, wire []byte, script string, partial bool) string {
	if instance == "" || strings.ContainsRune(instance, 0) || len(observed) == 0 || len(observed) > 8 || len(wire) == 0 || len(wire) > 256 {
		return ""
	}
	left := wire
	limited := false
	for _, slot := range observed {
		arg, rest, ok := bytes.Cut(left, []byte{0})
		if !ok || len(arg) == 0 || !utf8.ValidString(slot) || !utf8.Valid(arg) || string(arg[:min(len(arg), 31)]) != slot {
			return ""
		}
		limited = limited || len(slot) == 31
		left = rest
	}
	if partial {
		// Faults expose only a contiguous entry prefix. Check the remaining
		// installed operands, without publishing them as entry arguments.
		if len(left) == 0 {
			return ""
		}
		count := len(observed)
		for len(left) > 0 {
			arg, rest, ok := bytes.Cut(left, []byte{0})
			count++
			if !ok || count >= 8 || len(arg) == 0 || !utf8.Valid(arg) {
				return ""
			}
			left = rest
		}
	} else if len(left) > 0 || !limited {
		return ""
	}
	h := sha256.New()
	tag := prefix
	if script == "" {
		h.Write([]byte("agentprov.argv/v1\x00" + instance + "\x00"))
	} else {
		tag = scriptPrefix
		if partial {
			tag = partialPrefix
			h.Write([]byte("partial\x00"))
		}
		h.Write([]byte("agentprov.script_operand/v1\x00" + instance + "\x00" + script + "\x00"))
	}
	h.Write(wire)
	return tag + hex.EncodeToString(h.Sum(nil))
}

func Matches(instance string, observed, words []string, signature string) bool {
	return !IsScript(signature) && matches(instance, observed, words, signature, "")
}

func matches(instance string, observed, words []string, signature, script string) bool {
	partial := IsPartialScript(signature)
	if (!partial && len(observed) != len(words)) || len(words) > 8 || !Valid(signature) {
		return false
	}
	size := 0
	for _, word := range words {
		size += len(word) + 1
		if size > 256 || strings.ContainsRune(word, 0) {
			return false
		}
	}
	return commit(instance, observed, []byte(strings.Join(words, "\x00")+"\x00"), script, partial) == signature
}

func cleanExecutable(file string) bool {
	return len(file) > 1 && len(file) < 255 && path.IsAbs(file) && path.Clean(file) == file &&
		utf8.ValidString(file) && !strings.ContainsRune(file, 0)
}

// ScriptEntry requires the complete invoked name. Linux discards argv[0]
// for #! files, so it cannot be recovered from the installed vector.
func ScriptEntry(file string, observed []string) bool {
	return len(observed) >= 1 && len(observed) < 8 && len(observed[0]) < 31 &&
		cleanExecutable(file) && observed[0] == path.Base(file)
}

// CommitScript checks only the direct interpreter + exact script path + tail
// form. Options, nested interpreters and rewritten operands stay unverified.
func CommitScript(instance, file string, observed []string, wire []byte, partial bool) string {
	if len(wire) > 256 || !ScriptEntry(file, observed) {
		return ""
	}
	interpreter, left, ok := bytes.Cut(wire, []byte{0})
	if !ok || !cleanExecutable(string(interpreter)) || string(interpreter) == file {
		return ""
	}
	operand, tail, ok := bytes.Cut(left, []byte{0})
	if !ok || string(operand) != file {
		return ""
	}
	return commit(instance, observed, append([]byte(observed[0]+"\x00"), tail...), file, partial)
}

func MatchesScript(instance, file string, observed, words []string, signature string) bool {
	return IsScript(signature) && ScriptEntry(file, observed) && matches(instance, observed, words, signature, file)
}
