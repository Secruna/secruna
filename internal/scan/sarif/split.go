// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// ErrSplitName is returned when a unit id gives no safe file name for
// --sarif-split, or two units give the same one.
var ErrSplitName = errors.New("sarif: a unit id gives no safe or no unique --sarif-split file name")

// File is one SARIF file to write. Name is empty for the one file of a scan
// without Split, otherwise the file name inside the --sarif-split directory.
type File struct {
	Name string
	Data []byte
}

// Files renders res into the SARIF files to write (scan-engine §6.1) and
// returns the warnings of the rendering (sarif_truncated). Without Split all
// runs go into one file, which holds at most 20 (ErrTooManyRuns); with Split
// each run is its own file named after its unit id with / replaced by _. A
// file over 10 MB after gzip is ErrTooLarge, or ErrUnitTooLarge with Split.
// Nothing is written here: the caller writes every file through the safe
// writer.
func Files(res *schema.Result, opts Options) ([]File, []schema.Diagnostic, error) {
	runs, diags, err := buildRuns(res, opts)
	if err != nil {
		return nil, nil, err
	}

	limit := cmp.Or(opts.gzipLimit, maxGzipBytes)

	if !opts.Split {
		if len(runs) > maxRuns {
			return nil, nil, ErrTooManyRuns
		}

		all := make([]Run, 0, len(runs))
		for _, r := range runs {
			all = append(all, r.run)
		}

		data, err := encode(all, limit)
		if err != nil {
			return nil, nil, err
		}

		return []File{{Data: data}}, diags, nil
	}

	files := make([]File, 0, len(runs))
	seen := map[string]bool{}

	for _, r := range runs {
		name, err := fileName(r.unit)
		if err != nil {
			return nil, nil, err
		}

		// Case-insensitive file systems would merge two names that differ in case.
		if seen[strings.ToLower(name)] {
			return nil, nil, ErrSplitName
		}

		seen[strings.ToLower(name)] = true

		data, err := encode([]Run{r.run}, limit)
		if errors.Is(err, ErrTooLarge) {
			return nil, nil, ErrUnitTooLarge
		}

		if err != nil {
			return nil, nil, err
		}

		files = append(files, File{Name: name, Data: data})
	}

	return files, diags, nil
}

// fileName is the unit id with / replaced by _ and the suffix .sarif. An id
// with a character that is a path separator, a drive or stream separator, a
// wildcard or a control character on some system is refused, except the ':'
// before the label of a user unit, which is replaced by _ too.
func fileName(unit string) (string, error) {
	if label, ok := strings.CutPrefix(unit, userUnit+":"); ok {
		unit = userUnit + "_" + label
	}

	if strings.ContainsFunc(unit, func(r rune) bool { return r < 0x20 || r == 0x7f || strings.ContainsRune(`\:*?"<>|`, r) }) {
		return "", ErrSplitName
	}

	return strings.ReplaceAll(unit, "/", "_") + ".sarif", nil
}

// encode serialises one SARIF log of runs and checks its gzip size.
func encode(runs []Run, limit int) ([]byte, error) {
	out, err := json.MarshalIndent(Log{Schema: schemaURI, Version: "2.1.0", Runs: runs}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sarif: encode: %w", err)
	}

	out = append(out, '\n')

	if err := checkSize(out, limit); err != nil {
		return nil, err
	}

	return out, nil
}
