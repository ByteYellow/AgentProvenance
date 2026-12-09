// uv-handoff is a one-epoch observer for a trusted local controller. It
// accepts a Scope as one JSON line, reports readiness, then waits for "finish".
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
)

func run(in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 4096), 512<<10)
	if !lines.Scan() {
		return errors.New("expected scope JSON")
	}
	var scope uvhandoff.Scope
	d := json.NewDecoder(bytes.NewReader(lines.Bytes()))
	d.DisallowUnknownFields()
	if err := d.Decode(&scope); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("expected a single scope")
	}
	c, err := uvhandoff.Start(scope)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err = fmt.Fprintln(out, `{"status":"ready"}`); err != nil {
		return err
	}
	if !lines.Scan() || lines.Text() != "finish" {
		return fmt.Errorf("%w: controller left before finish", uvhandoff.ErrIncomplete)
	}
	b, err := c.Finish()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Status string          `json:"status"`
		Batch  uvhandoff.Batch `json:"batch"`
	}{"sealed", b})
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		status := "invalid"
		switch {
		case errors.Is(err, uvhandoff.ErrUnsupported):
			status = "unsupported"
		case errors.Is(err, uvhandoff.ErrUnavailable):
			status = "unavailable"
		case errors.Is(err, uvhandoff.ErrIncomplete):
			status = "incomplete"
		}
		json.NewEncoder(os.Stdout).Encode(map[string]string{"status": status, "reason": err.Error()})
		os.Exit(1)
	}
}
