// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/secruna/secruna/pkg/schema"
)

// ExitInternal is the exit code of an internal error, which includes an
// output write failure (scan-engine §5.8).
const ExitInternal = 3

// ErrWrite is returned when the result cannot be written. Its text names the
// step and the system error, never the content.
var ErrWrite = errors.New("report: write result")

// RenderJSON serialises res as secruna.scan/v1 (scan-engine §5.7): object
// keys in lexical order at every depth, two-space indentation, one final
// newline, no HTML escaping. The bytes are validated against the embedded
// schema scan-v1 before they are returned; a result that does not match is
// an error wrapping ErrInvalid.
func RenderJSON(res schema.Result) ([]byte, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrInvalid, err)
	}

	// Decoding into maps and encoding again sorts every object's keys:
	// encoding/json writes map keys in sorted byte order. Numbers keep their
	// text.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: decode: %w", ErrInvalid, err)
	}

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(v); err != nil { // Encode ends the value with one newline.
		return nil, fmt.Errorf("%w: encode: %w", ErrInvalid, err)
	}

	if err := schema.Validate(schema.ScanV1, buf.Bytes()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	return buf.Bytes(), nil
}

// WriteJSON renders res and writes it to path atomically: a temporary file
// in the directory of path, written, synced, set to mode 0644 and renamed
// over path. The bytes pass the late secret scan of SafeWriter first; a hit
// is an error, because no diagnostic could be returned with a redacted
// result. On any error the temporary file is removed and an earlier file at
// path is unchanged. Errors wrap ErrWrite, ErrInvalid or ErrLateRedaction;
// ExitCode maps each to ExitInternal.
func WriteJSON(ctx context.Context, path string, res schema.Result) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}

	data, err := RenderJSON(res)
	if err != nil {
		return err
	}

	_, err = SafeWriter{StrictLate: true}.ToFile(ctx, path, Output{Format: "json", Data: data, Findings: res.Findings})

	return err
}

func writeAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("%w: create temporary file: %w", ErrWrite, cause(err))
	}

	name := tmp.Name()

	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("%w: write: %w", ErrWrite, cause(err))
	}

	if err := tmp.Chmod(0o644); err != nil {
		return fmt.Errorf("%w: set mode: %w", ErrWrite, cause(err))
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("%w: sync: %w", ErrWrite, cause(err))
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close: %w", ErrWrite, cause(err))
	}

	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("%w: rename: %w", ErrWrite, cause(err))
	}

	// The complete result is in place now. A directory that cannot be synced
	// (no read permission, or a file system without directory sync) costs only
	// durability after a power loss; an error would claim that nothing was
	// written.
	_ = syncDir(filepath.Dir(path))

	return nil
}

// syncDir syncs dir, so that a rename into it survives a power loss. Windows
// refuses to sync a directory handle, so nothing is done there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}

	d, err := os.Open(dir) //nolint:gosec // G304: the directory of the output the user named.
	if err != nil {
		return err
	}

	return errors.Join(d.Sync(), d.Close())
}

// cause strips the path from an os error, so that an error message carries
// no host path.
func cause(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}

	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}

	return err
}

// ExitCode maps an error of WriteJSON, RenderJSON or Assemble to the exit
// code of scan-engine §5.8: 0 for nil, otherwise ExitInternal, because
// every error of this package is an internal error or an output write
// failure, after which the partial result is not written.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}

	return ExitInternal
}
