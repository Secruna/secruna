// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v3"
)

// Kinds of a catalogue policy (policy-language D.1).
const (
	KindFoundation = "foundation" // sets the defaults; exactly one is in force
	KindAddOn      = "add-on"     // rules added on top of the foundation
)

// CatalogueSchema is the schema of the manifest catalogue/catalogue.yaml.
const CatalogueSchema = "secruna.catalogue/v1"

// maxCatalogue bounds the manifest that ReadCatalogue decodes.
const maxCatalogue = 64 << 10

// Catalogue is the manifest secruna.catalogue/v1 (policy-language D.2): Secruna's ready
// policies, each a file of this package that guard init --template and Control both read.
type Catalogue struct {
	Schema   string  `yaml:"schema"`
	Policies []Entry `yaml:"policies"`
}

// Entry is one catalogue policy of the manifest.
type Entry struct {
	ID          string `yaml:"id"`          // equals the file's name
	Name        string `yaml:"name"`        // 1-60 characters, one line
	Description string `yaml:"description"` // 1-400 characters, one line
	Kind        string `yaml:"kind"`        // KindFoundation or KindAddOn
	Version     int    `yaml:"version"`     // ≥ 1, raised by every change of the file
	File        string `yaml:"file"`        // <id>.yaml, relative to this package
}

// validID reports whether id matches ^[a-z][a-z0-9-]{0,31}$. A function, not a package-level
// regular expression: the package is on the hook's import graph, which does no init work.
func validID(id string) bool {
	if id == "" || len(id) > 32 || id[0] < 'a' || id[0] > 'z' {
		return false
	}
	for _, c := range []byte(id) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ReadCatalogue decodes and checks the embedded manifest. Any unknown key, missing member,
// value out of range, duplicate id or file that is not embedded is an error.
func ReadCatalogue() (Catalogue, error) {
	data, err := Files.ReadFile("catalogue/catalogue.yaml")
	if err != nil {
		return Catalogue{}, fmt.Errorf("catalogue: %w", err)
	}
	return parseCatalogue(data)
}

func parseCatalogue(data []byte) (Catalogue, error) {
	if len(data) > maxCatalogue {
		return Catalogue{}, errors.New("catalogue: manifest too large")
	}
	var c Catalogue
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Catalogue{}, errors.New("catalogue: manifest does not decode")
	}
	if c.Schema != CatalogueSchema || len(c.Policies) == 0 {
		return Catalogue{}, errors.New("catalogue: schema is not " + CatalogueSchema + " or no policy is listed")
	}
	seen := map[string]bool{}
	for i, p := range c.Policies {
		line := func(s string, n int) bool {
			return s != "" && utf8.RuneCountInString(s) <= n && !strings.ContainsAny(s, "\r\n")
		}
		switch {
		case !validID(p.ID) || seen[p.ID]:
			return Catalogue{}, fmt.Errorf("catalogue: policy %d: invalid or duplicate id", i+1)
		case !line(p.Name, 60) || !line(p.Description, 400):
			return Catalogue{}, fmt.Errorf("catalogue: %s: name or description missing, too long or not one line", p.ID)
		case p.Kind != KindFoundation && p.Kind != KindAddOn:
			return Catalogue{}, fmt.Errorf("catalogue: %s: kind is not %s or %s", p.ID, KindFoundation, KindAddOn)
		case p.Version < 1:
			return Catalogue{}, fmt.Errorf("catalogue: %s: version is below 1", p.ID)
		case p.File != p.ID+".yaml":
			return Catalogue{}, fmt.Errorf("catalogue: %s: file is not %s.yaml", p.ID, p.ID)
		}
		if _, err := Files.ReadFile(p.File); err != nil {
			return Catalogue{}, fmt.Errorf("catalogue: %s: file is not embedded", p.ID)
		}
		seen[p.ID] = true
	}
	return c, nil
}
