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
	prefix                = "installed-v1:"
	scriptPrefix          = "script-operand-v1:"
	partialPrefix         = "script-operand-partial-v1:"
	installedScriptPrefix = "script-installed-v1:"
)

func IsPartialScript(s string) bool   { return strings.HasPrefix(s, partialPrefix) }
func IsInstalledScript(s string) bool { return strings.HasPrefix(s, installedScriptPrefix) }
func IsScript(s string) bool {
	return strings.HasPrefix(s, scriptPrefix) || IsPartialScript(s) || IsInstalledScript(s)
}

func Valid(s string) bool {
	_, digest, _ := strings.Cut(s, ":")
	if !(strings.HasPrefix(s, prefix) || IsScript(s)) || len(digest) != sha256.Size*2 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// Check the original entry, before any display-only command reconstruction.
func ValidEntry(digest, file string, argv []string, incomplete bool, source any) bool {
	if !Valid(digest) || len(argv) == 0 {
		return false
	}
	if IsInstalledScript(digest) {
		return incomplete && source == "installed_vector" && len(argv) >= 2 && cleanExecutable(file) && argv[1] == file[:min(31, len(file))]
	}
	return !IsScript(digest) || (source == nil && incomplete == IsPartialScript(digest) && ScriptEntry(file, argv))
}

// Commit accepts only the exact projection of the installed NUL-delimited
// vector onto the original 31-byte entry prefixes. Missing slots, invalid
// encodings, interpreter rewrites and incomplete reads get no commitment.
func Commit(instance string, observed []string, wire []byte) string {
	return commit(instance, observed, wire, "", prefix)
}

func commit(instance string, observed []string, wire []byte, script, tag string) string {
	if instance == "" || strings.ContainsRune(instance, 0) || len(observed) == 0 || len(observed) > 8 || len(wire) == 0 || len(wire) > 256 {
		return ""
	}
	count := 0
	limited := false
	for left := wire; len(left) > 0; {
		arg, rest, ok := bytes.Cut(left, []byte{0})
		if !ok || len(arg) == 0 || !utf8.Valid(arg) {
			return ""
		}
		if count < len(observed) {
			slot := observed[count]
			if !utf8.ValidString(slot) || string(arg[:min(len(arg), 31)]) != slot {
				return ""
			}
			limited = limited || len(slot) == 31
		}
		count++
		left = rest
	}
	// Only a read fault permits extra installed operands beyond the entry prefix.
	if tag == partialPrefix {
		if count <= len(observed) || count >= 8 {
			return ""
		}
	} else if count != len(observed) || (!limited && tag != installedScriptPrefix) {
		return ""
	}
	h := sha256.New()
	if script == "" {
		h.Write([]byte("agentprov.argv/v1\x00" + instance + "\x00"))
	} else {
		switch tag {
		case partialPrefix:
			h.Write([]byte("partial\x00"))
		case installedScriptPrefix:
			h.Write([]byte("installed\x00"))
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
	tag := signature[:len(signature)-sha256.Size*2]
	return commit(instance, observed, []byte(strings.Join(words, "\x00")+"\x00"), script, tag) == signature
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

// Only accept the direct interpreter + exact script path + tail form.
func scriptOperands(file string, wire []byte) []byte {
	interpreter, operands, _ := bytes.Cut(wire, []byte{0})
	if len(wire) > 256 || !cleanExecutable(string(interpreter)) || string(interpreter) == file ||
		!bytes.HasPrefix(operands, []byte(file+"\x00")) {
		return nil
	}
	return operands
}

func CommitScript(instance, file string, observed []string, wire []byte, partial bool) string {
	operands := scriptOperands(file, wire)
	if operands == nil || !ScriptEntry(file, observed) {
		return ""
	}
	tail := operands[len(file)+1:]
	// An interpreter option identical to the script path is ambiguous on a fault.
	if partial && bytes.HasPrefix(tail, []byte(file+"\x00")) {
		return ""
	}
	tag := scriptPrefix
	if partial {
		tag = partialPrefix
	}
	return commit(instance, observed, append([]byte(observed[0]+"\x00"), tail...), file, tag)
}

// CommitInstalledScript uses the kernel filename and the full installed tail.
// The sensor has already checked that the kernel added one argument.
func CommitInstalledScript(instance, file string, argv []string, wire []byte) string {
	if len(argv) < 2 || !cleanExecutable(file) {
		return ""
	}
	return commit(instance, argv[1:], scriptOperands(file, wire), file, installedScriptPrefix)
}

func MatchesScript(instance, file string, observed, words []string, signature string) bool {
	if IsInstalledScript(signature) {
		if len(observed) < 2 || len(words) == 0 || words[0] != path.Base(file) && words[0] != file {
			return false
		}
		return matches(instance, observed[1:], append([]string{file}, words[1:]...), signature, file)
	}
	return IsScript(signature) && ScriptEntry(file, observed) && matches(instance, observed, words, signature, file)
}
