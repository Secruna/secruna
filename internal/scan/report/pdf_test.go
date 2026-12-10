// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/report/typst"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	pdfFixture = "testdata/multi-client-result.json"
	pdfGolden  = "testdata/pdf/data.json"
)

// pdfHeadings are the headings of the assessment report outline (FR-2.11): sections 1 to 9
// and appendices A and B. The cover has no heading; its title is checked separately.
func pdfHeadings() []string {
	return []string{
		"Executive summary", "Scope and method", "Inventory", "Findings by severity",
		"OWASP Agentic Top 10 view", "Remediation plan", "Recommended policy", "Not assessed",
		"Limits of this assessment", "Appendix A: Rule catalogue", "Appendix B: Suppressed and baselined findings",
	}
}

// pdfOptions are the cover fields of the golden data file.
func pdfOptions() report.PDFOptions {
	return report.PDFOptions{Title: "Agent configuration assessment", ClientName: "Acme", Assessor: "Alice"}
}

func readPDFResult(t *testing.T) schema.Result {
	t.Helper()

	raw, err := os.ReadFile(pdfFixture)
	if err != nil {
		t.Fatal(err)
	}

	res, err := report.ReadResult(raw)
	if err != nil {
		t.Fatalf("ReadResult(%s): %v", pdfFixture, err)
	}

	return res
}

// pdfDataDoc is the part of data.json that the tests read.
type pdfDataDoc struct {
	Policy      string   `json:"policy"`
	Limits      []string `json:"limits"`
	NotAssessed struct {
		Fixed []string `json:"fixed"`
	} `json:"not_assessed"`
}

func decodePDFData(t *testing.T, data []byte) pdfDataDoc {
	t.Helper()

	var d pdfDataDoc
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatalf("data.json does not decode: %v", err)
	}

	return d
}

// TestPDFDataGolden: the data file handed to Typst for the fixture is byte-identical to the
// golden file, and it is the same on a second run (no map order, clock or locale in it).
func TestPDFDataGolden(t *testing.T) {
	t.Parallel()

	res := readPDFResult(t)

	got, err := report.PDFData(res, pdfOptions())
	if err != nil {
		t.Fatal(err)
	}

	again, err := report.PDFData(res, pdfOptions())
	if err != nil || !bytes.Equal(got, again) {
		t.Fatalf("a second PDFData differs (err %v)", err)
	}

	want, err := os.ReadFile(pdfGolden)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Errorf("data.json differs from %s (-want +got):\n%s", pdfGolden, diff)
	}
}

// TestPDFDataPolicy: the Recommended policy section carries the starter policy generated from
// the same input (scan-engine §9), and a policy file given with --policy replaces it.
func TestPDFDataPolicy(t *testing.T) {
	t.Parallel()

	res := readPDFResult(t)

	var inv struct {
		MCPServers []report.MCPServerRecord `json:"mcp_servers"`
		Publish    []report.PublishTool     `json:"publish_tooling"`
	}
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}

	var tool struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(res.Tool, &tool); err != nil {
		t.Fatal(err)
	}

	// The fixture has two units and no finished_at: no single unit, the epoch date.
	want, err := report.EmitPolicy(report.EmitPolicyInput{
		Version: tool.Version, ScanDate: "1970-01-01", Servers: inv.MCPServers, Publish: inv.Publish,
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := report.PDFData(res, pdfOptions())
	if err != nil {
		t.Fatal(err)
	}

	got := decodePDFData(t, data).Policy
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("policy differs from the generated starter policy (-want +got):\n%s", diff)
	}

	if !strings.Contains(got, `"docs":`) {
		t.Errorf("the generated policy names no server of the inventory:\n%s", got)
	}

	opts := pdfOptions()
	opts.Policy = []byte("version: 1\nname: own-policy\nmode: observe\n")

	data, err = report.PDFData(res, opts)
	if err != nil {
		t.Fatal(err)
	}

	if got := decodePDFData(t, data).Policy; got != string(opts.Policy) {
		t.Errorf("policy = %q, want the --policy file", got)
	}
}

// TestPDFDataFixedTexts: the fixed "Limits" and "Not assessed" texts are in the data file.
func TestPDFDataFixedTexts(t *testing.T) {
	t.Parallel()

	data, err := report.PDFData(readPDFResult(t), pdfOptions())
	if err != nil {
		t.Fatal(err)
	}

	d := decodePDFData(t, data)
	joined := strings.Join(d.Limits, "\n")

	for _, want := range []string{"point in time", "configuration at rest", "files provided", "not a guarantee"} {
		if !strings.Contains(joined, want) {
			t.Errorf("limits lack %q:\n%s", want, joined)
		}
	}

	na := strings.Join(d.NotAssessed.Fixed, "\n")
	for _, want := range []string{"Runtime behaviour", "Model provider settings", "Network exposure", "Tool descriptions"} {
		if !strings.Contains(na, want) {
			t.Errorf("not-assessed text lacks %q:\n%s", want, na)
		}
	}
}

func TestPDFBypassInventory(t *testing.T) {
	t.Parallel()

	for _, id := range []string{
		"SCN-103", "SCN-104", "SCN-105", "SCN-108", "SCN-202", "SCN-301", "SCN-302", "SCN-304",
		"SCN-401", "SCN-402", "SCN-404", "SCN-506", "SCN-603", "SCN-605", "SCN-625", "SCN-645", "SCN-702", "SCN-705",
		"SCN-501", "CUSTOM-bypass",
	} {
		t.Run(id, func(t *testing.T) {
			res := readPDFResult(t)
			f := res.Findings[0]
			f.RuleID, f.Title, f.Message = id, "Configuration", "Recorded setting\x1b"
			f.Unit, f.Location = "repo:acme", schema.Location{Path: "settings.json", StartLine: 3}
			res.Findings = []schema.Finding{f}
			res.Suppressed = []schema.Suppressed{{Finding: f}}
			want := [][]string{}
			if id != "SCN-501" && id != "SCN-108" && id != "SCN-404" && id != "CUSTOM-bypass" {
				want = append(want,
					[]string{id + " Configuration", "repo:acme · settings.json:3", "Recorded setting", "reported"},
					[]string{id + " Configuration", "repo:acme · settings.json:3", "Recorded setting", "suppressed (Appendix B)"})
			}
			for _, custom := range []bool{false, true} {
				res.Findings[0].Custom, res.Suppressed[0].Finding.Custom = custom, custom
				if custom {
					want = [][]string{}
				}
				data, err := report.PDFData(res, pdfOptions())
				if err != nil {
					t.Fatal(err)
				}
				var d struct {
					Inventory struct {
						Bypass [][]string `json:"bypass"`
					} `json:"inventory"`
				}
				if err := json.Unmarshal(data, &d); err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(want, d.Inventory.Bypass); diff != "" {
					t.Errorf("custom=%t bypass inventory (-want +got):\n%s", custom, diff)
				}
			}
		})
	}

	src, err := fs.ReadFile(typst.Files(), "sections/findings.typ")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `tbl(("Finding", "Location", "Configuration", "Status"), d.inventory.bypass,`) {
		t.Error("template does not render the bypass rows")
	}
}

// TestReadResultRefusals: an upload projection, a document of another schema and a document
// that does not parse are refused; nothing of the input is echoed.
func TestReadResultRefusals(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(pdfFixture)
	if err != nil {
		t.Fatal(err)
	}

	upload := strings.Replace(string(raw), `"complete": true,`, `"complete": true, "projection": "upload",`, 1)
	if upload == string(raw) {
		t.Fatal("fixture: no place for run.projection")
	}

	cases := []struct {
		name string
		doc  string
		want error
	}{
		{"upload projection", upload, report.ErrUploadProjection},
		{"other schema", `{"schema":"secruna.baseline/v1"}`, report.ErrInvalid},
		{"not JSON", `{"schema":`, report.ErrInvalid},
		{"empty", ``, report.ErrInvalid},
	}
	for _, tc := range cases {
		_, err := report.ReadResult([]byte(tc.doc))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.want)
		}
	}
}

// TestPDFTemplate: the embedded template holds every heading of the outline, the header and
// footer texts, sets A4 and the document title, and has no package import and no image (no
// third-party logo, nothing to download).
func TestPDFTemplate(t *testing.T) {
	t.Parallel()

	var all strings.Builder

	files := typst.Files()
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		b, err := fs.ReadFile(files, path)
		all.Write(b)

		if !strings.HasSuffix(path, ".typ") {
			t.Errorf("%s: not a template file", path)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := fs.Stat(files, "main.typ"); err != nil {
		t.Fatal("no main.typ")
	}

	src := all.String()
	for _, want := range append(pdfHeadings(), `paper: "a4"`, "Generated by Secruna", "set document(") {
		if !strings.Contains(src, want) {
			t.Errorf("template lacks %q", want)
		}
	}

	for _, bad := range []string{"@preview", "image(", "read(\"/", "plugin("} {
		if strings.Contains(src, bad) {
			t.Errorf("template has %q", bad)
		}
	}
}
