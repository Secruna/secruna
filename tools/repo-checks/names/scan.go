// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package names

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Hit is one match. It carries no part of the term or of the matched text.
type Hit struct {
	Place   string
	Line    int
	Ordinal int
}

// String renders a hit as "place:line: deny-list term #n". Line 0 means the
// name of the place itself.
func (h Hit) String() string {
	if h.Line == 0 {
		return fmt.Sprintf("%s: (name) deny-list term #%d", h.Place, h.Ordinal)
	}

	return fmt.Sprintf("%s:%d: deny-list term #%d", h.Place, h.Line, h.Ordinal)
}

// ScanText matches every line of r. The place is used for reporting only.
func ScanText(terms []Term, place string, r io.Reader) ([]Hit, error) {
	terms = active(terms)

	var hits []Hit

	reader := bufio.NewReader(r)

	for line := 1; ; line++ {
		text, err := reader.ReadString('\n')

		for _, ordinal := range Match(terms, text) {
			hits = append(hits, Hit{Place: place, Line: line, Ordinal: ordinal})
		}

		if errors.Is(err, io.EOF) {
			return hits, nil
		}

		if err != nil {
			return nil, fmt.Errorf("read %s: %w", place, err)
		}
	}
}

// ScanFiles matches the name and the content of every listed file below root.
// A listed path that no longer exists (deleted but still in the index) is
// skipped; any other read error is returned, because a file that cannot be
// read has not been checked.
func ScanFiles(terms []Term, root string, files []string) ([]Hit, int, error) {
	var (
		hits    []Hit
		scanned int
	)

	for _, name := range files {
		for _, ordinal := range Match(active(terms), name) {
			hits = append(hits, Hit{Place: name, Ordinal: ordinal})
		}

		found, err := scanFile(terms, root, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, scanned, err
		}

		scanned++

		hits = append(hits, found...)
	}

	return hits, scanned, nil
}

func scanFile(terms []Term, root, name string) (hits []Hit, err error) {
	path := filepath.Join(root, filepath.FromSlash(name))

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", name, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return nil, fmt.Errorf("readlink %s: %w", name, err)
		}

		return ScanText(terms, name, strings.NewReader(target))
	}

	if !info.Mode().IsRegular() {
		return nil, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}

	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", name, closeErr)
		}
	}()

	return ScanText(terms, name, file)
}
