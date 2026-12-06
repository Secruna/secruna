// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// MaxUploadBytes is the largest uncompressed upload request (scan-engine
// §10.5); a larger one is refused before anything is sent.
const MaxUploadBytes = 5 << 20

// ErrUploadTooLarge is returned for an upload request above MaxUploadBytes.
var ErrUploadTooLarge = errors.New("report: the upload is larger than 5 MiB; scan fewer units per upload")

// UploadFields returns the evidence fields that a rule marks upload: true.
// An unknown rule returns none, so its evidence does not leave the machine.
type UploadFields func(ruleID string) []string

// modifierFields are the members of a severity modifier that are uploaded;
// the free-text note is not.
var modifierFields = []string{"modifier", "from", "to"} //nolint:gochecknoglobals // immutable allow-list

// UploadProjection returns the upload projection of a result (scan-engine
// §10.5): run.projection is upload; run.host, run.roots and units[].root are
// removed and run.executed keeps program names only; a finding's message is
// its title, its remediation is empty and its evidence keeps only the fields
// of fields plus severity modifiers without note; a diagnostic's message is
// its code; a not-assessed entry has no detail. Everything else is kept. The
// input is not changed. Evidence that is not an object is an error.
func UploadProjection(res schema.Result, fields UploadFields) (schema.Result, error) {
	up := res

	var err error
	if up.Run, err = projectRun(res.Run); err != nil {
		return schema.Result{}, err
	}

	if up.Units, err = projectUnits(res.Units); err != nil {
		return schema.Result{}, err
	}

	up.Findings = make([]schema.Finding, len(res.Findings))
	for i, f := range res.Findings {
		if up.Findings[i], err = projectFinding(f, fields(f.RuleID)); err != nil {
			return schema.Result{}, err
		}
	}

	up.Suppressed = make([]schema.Suppressed, len(res.Suppressed))
	for i, s := range res.Suppressed {
		up.Suppressed[i] = s
		if up.Suppressed[i].Finding, err = projectFinding(s.Finding, fields(s.Finding.RuleID)); err != nil {
			return schema.Result{}, err
		}
	}

	up.Diagnostics = make([]schema.Diagnostic, len(res.Diagnostics))
	for i, d := range res.Diagnostics {
		d.Message = d.Code
		up.Diagnostics[i] = d
	}

	up.NotAssessed = make([]schema.NotAssessed, len(res.NotAssessed))
	for i, n := range res.NotAssessed {
		n.Detail = ""
		up.NotAssessed[i] = n
	}

	return up, nil
}

// UploadRequest returns the body of POST /v1/device/scans, uncompressed:
// {"client_scan_id": id, "scan": projection}. The id must be a UUIDv7, the
// result an upload projection that validates against secruna.scan/v1, and
// the body at most MaxUploadBytes (ErrUploadTooLarge otherwise).
func UploadRequest(id string, projection schema.Result) ([]byte, error) {
	// client_scan_id is a UUIDv7 in its lowercase text form. Built on use, not at
	// initialisation (guard-runtime §2.1 rule 3).
	clientScanID := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !clientScanID.MatchString(id) {
		return nil, fmt.Errorf("%w: client_scan_id is not a UUIDv7", ErrInvalid)
	}

	var run struct {
		Projection string `json:"projection"`
	}
	if json.Unmarshal(projection.Run, &run) != nil || run.Projection != "upload" {
		return nil, fmt.Errorf("%w: not an upload projection", ErrInvalid)
	}

	if raw, err := json.Marshal(projection); err != nil || len(raw) > MaxUploadBytes {
		return nil, errors.Join(ErrUploadTooLarge, err)
	}

	scan, err := RenderJSON(projection)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(struct {
		ClientScanID string          `json:"client_scan_id"`
		Scan         json.RawMessage `json:"scan"`
	}{id, scan})
	if err != nil {
		return nil, fmt.Errorf("%w: encode upload: %w", ErrInvalid, err)
	}

	if len(body) > MaxUploadBytes {
		return nil, ErrUploadTooLarge
	}

	return body, nil
}

func decodeObject(raw json.RawMessage, what string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, fmt.Errorf("%w: %s is not an object", ErrInvalid, what)
	}

	return m, nil
}

func encode(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: encode upload projection: %w", ErrInvalid, err)
	}

	return raw, nil
}

func projectRun(raw json.RawMessage) (json.RawMessage, error) {
	run, err := decodeObject(raw, "run")
	if err != nil {
		return nil, err
	}

	delete(run, "host")
	delete(run, "roots")
	run["projection"] = json.RawMessage(`"upload"`)

	// run.executed records absolute program paths, which may hold spaces;
	// only the program's base name is uploaded (executedName).
	if e, ok := run["executed"]; ok {
		var executed []string
		if json.Unmarshal(e, &executed) != nil {
			return nil, fmt.Errorf("%w: run.executed is not a list", ErrInvalid)
		}

		for i, x := range executed {
			executed[i] = executedName(x)
		}

		if run["executed"], err = encode(executed); err != nil {
			return nil, err
		}
	}

	return encode(run)
}

// executedArgs is the only argument list of run.executed that is uploaded:
// the one version detection runs.
const executedArgs = " --version"

// executedName reduces one run.executed entry, "<program path> <arguments>",
// to the text after its last path separator. The program path may contain
// spaces, so the entry is not split at one: the known arguments are kept
// after the base name, and anything else keeps only what follows the last
// separator. The result never holds a path separator.
func executedName(x string) string {
	program, known := strings.CutSuffix(x, executedArgs)
	name := strings.TrimSpace(program[strings.LastIndexAny(program, `/\`)+1:])

	if known {
		return name + executedArgs
	}

	return name
}

func projectUnits(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return raw, nil
	}

	var units []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &units); err != nil {
		return nil, fmt.Errorf("%w: units is not a list of objects", ErrInvalid)
	}

	for _, u := range units {
		delete(u, "root")
	}

	return encode(units)
}

func projectFinding(f schema.Finding, keep []string) (schema.Finding, error) {
	f.Message = f.Title
	f.Remediation = ""

	ev := map[string]json.RawMessage{}
	if len(f.Evidence) > 0 {
		var err error
		if ev, err = decodeObject(f.Evidence, "evidence"); err != nil {
			return f, err
		}
	}

	out := map[string]json.RawMessage{}
	for k, v := range ev {
		if slices.Contains(keep, k) && k != "severity_modifiers" {
			out[k] = v
		}
	}

	if raw, ok := ev["severity_modifiers"]; ok {
		var mods []map[string]json.RawMessage
		if json.Unmarshal(raw, &mods) != nil {
			return f, fmt.Errorf("%w: severity_modifiers is not a list of objects", ErrInvalid)
		}

		kept := make([]map[string]json.RawMessage, len(mods))
		for i, m := range mods {
			kept[i] = map[string]json.RawMessage{}
			for _, k := range modifierFields {
				if v, ok := m[k]; ok {
					kept[i][k] = v
				}
			}
		}

		var err error
		if out["severity_modifiers"], err = encode(kept); err != nil {
			return f, err
		}
	}

	var err error
	f.Evidence, err = encode(out)

	return f, err
}
