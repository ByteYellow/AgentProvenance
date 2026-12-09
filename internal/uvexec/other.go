//go:build !linux || !arm64

package uvexec

import "context"

func captureOwned(_ context.Context, _ Options, e *epoch) error {
	e.gap = "unsupported host: Linux ARM64 required"
	return nil
}
