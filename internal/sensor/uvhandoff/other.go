//go:build !linux || !arm64

package uvhandoff

func Start(Scope) (Capture, error) { return nil, ErrUnsupported }
