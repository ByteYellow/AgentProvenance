// Package execproof checks bounded command equality, not the authenticity of
// the collector or the identity of the caller.
package execproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

const prefix = "installed-v1:"

func Valid(s string) bool {
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s[len(prefix):])
	return err == nil
}

// Commit accepts only the exact projection of the installed NUL-delimited
// vector onto the original 31-byte entry prefixes. Missing slots, invalid
// encodings, interpreter rewrites and incomplete reads get no commitment.
func Commit(instance string, observed []string, wire []byte) string {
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
	if len(left) > 0 || !limited {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("agentprov.argv/v1\x00" + instance + "\x00"))
	h.Write(wire)
	return prefix + hex.EncodeToString(h.Sum(nil))
}

func Matches(instance string, observed, words []string, signature string) bool {
	if len(observed) != len(words) || len(words) > 8 || !Valid(signature) {
		return false
	}
	size := 0
	for _, word := range words {
		size += len(word) + 1
		if size > 256 || strings.ContainsRune(word, 0) {
			return false
		}
	}
	return Commit(instance, observed, []byte(strings.Join(words, "\x00")+"\x00")) == signature
}
