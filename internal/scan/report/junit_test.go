// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

type junitDocument struct {
	Suites []struct {
		Name     string `xml:"name,attr"`
		Tests    int    `xml:"tests,attr"`
		Failures int    `xml:"failures,attr"`
		Skipped  int    `xml:"skipped,attr"`
		Cases    []struct {
			Name     string `xml:"name,attr"`
			Failures []struct {
				Message string `xml:"message,attr"`
				Text    string `xml:",chardata"`
			} `xml:"failure"`
			Skipped *struct{} `xml:"skipped"`
		} `xml:"testcase"`
	} `xml:"testsuite"`
}

// wellFormedXML checks what an XML 1.0 parser such as xmllint requires and
// xml.Unmarshal does not: the declaration first, exactly one root element,
// no text outside it, no repeated attribute, no DTD and no undeclared prefix.
// The strict decoder itself checks nesting, entities and the character range.
func wellFormedXML(data []byte) error {
	if !bytes.HasPrefix(data, []byte(xml.Header)) {
		return errors.New("no XML declaration at the start")
	}
	d := xml.NewDecoder(bytes.NewReader(data[len(xml.Header):]))
	depth, roots := 0, 0
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			seen := map[xml.Name]bool{}
			for _, a := range tok.Attr {
				if seen[a.Name] || a.Name.Space != "" {
					return fmt.Errorf("attribute %q repeated or prefixed", a.Name.Local)
				}
				seen[a.Name] = true
			}
			if tok.Name.Space != "" {
				return fmt.Errorf("element %q has an undeclared prefix", tok.Name.Local)
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(tok)) > 0 {
				return errors.New("text outside the root element")
			}
		default:
			return fmt.Errorf("unexpected %T", tok)
		}
	}
	if roots != 1 {
		return fmt.Errorf("%d root elements", roots)
	}
	// RawToken does not match end tags with start tags; Token does.
	d = xml.NewDecoder(bytes.NewReader(data))
	for {
		if _, err := d.Token(); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

func TestWellFormedXML(t *testing.T) {
	for name, body := range map[string]string{
		"two roots":          "<a></a><b></b>",
		"no root":            "\n",
		"text after root":    "<a></a>x",
		"repeated attribute": `<a b="1" b="2"></a>`,
		"crossed tags":       "<a><b></a></b>",
		"open tag":           "<a>",
		"raw markup":         `<a b="<redacted:jwt>"></a>`,
		"marker element":     "<a><redacted:jwt></a>",
		"control character":  "<a>\x01</a>",
		"control reference":  "<a>&#1;</a>",
		"unknown entity":     "<a>&nbsp;</a>",
		"doctype":            "<!DOCTYPE a><a></a>",
	} {
		if wellFormedXML([]byte(xml.Header+body)) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if wellFormedXML([]byte("<a></a>")) == nil {
		t.Error("missing declaration accepted")
	}
	if err := wellFormedXML([]byte(xml.Header + `<a b="&lt;"><c>&#xA;</c></a>` + "\n")); err != nil {
		t.Errorf("valid document refused: %v", err)
	}
	golden, err := os.ReadFile("testdata/junit.xml")
	if err != nil {
		t.Fatal(err)
	}
	if err := wellFormedXML(golden); err != nil {
		t.Errorf("golden: %v", err)
	}
}

// TestJUnitLateHitFailsClosed: a secret pattern that only the joined
// path:line text forms must not reach SafeWriter, whose marker is raw markup.
func TestJUnitLateHitFailsClosed(t *testing.T) {
	res, selected := ciFixture(t)
	res.Findings[0].Location = schema.Location{Path: "config/password", StartLine: 12345678}
	data, err := RenderJUnit(res, selected)
	if !errors.Is(err, ErrLateRedaction) || len(data) != 0 {
		t.Fatalf("late hit: %d bytes, error %v; want none and ErrLateRedaction", len(data), err)
	}
	if strings.Contains(err.Error(), "12345678") {
		t.Fatal("the error carries content")
	}
}

func decodeJUnit(t *testing.T, data []byte) junitDocument {
	t.Helper()
	if err := wellFormedXML(data); err != nil {
		t.Fatalf("not well-formed: %v", err)
	}
	var doc junitDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func checkJUnitDisplayFields(t *testing.T, data []byte, visible string) {
	t.Helper()
	var doc struct {
		Suites []junitSuite `xml:"testsuite"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Suites) != 1 || doc.Suites[0].Name != visible || len(doc.Suites[0].Cases) != 2 {
		t.Fatalf("suite display fields differ: %+v", doc)
	}
	for _, c := range doc.Suites[0].Cases {
		if c.Classname != visible {
			t.Fatalf("class display differs: %q", c.Classname)
		}
		if c.Name == "unassessed" {
			if c.Skipped == nil || c.Skipped.Message != visible+" "+visible {
				t.Fatalf("skipped display differs: %+v", c)
			}
		} else if c.Name != visible || len(c.Failures) != 1 || c.Failures[0].Message != visible+": "+visible || c.Failures[0].Text != "dir/"+visible+".json:1\n"+visible {
			t.Fatalf("failure display differs: %+v", c)
		}
	}
}

func TestJUnitGoldenMultiUnit(t *testing.T) {
	res, selected := ciFixture(t)
	data := ciRender(t, "junit", res, selected)
	ciGolden(t, "junit.xml", data)
	doc := decodeJUnit(t, data)
	if len(doc.Suites) != 2 || doc.Suites[0].Name != "acme/a" || doc.Suites[1].Name != "acme/b" {
		t.Fatal("units differ")
	}
	if doc.Suites[0].Tests != 7 || doc.Suites[0].Failures != 2 || doc.Suites[1].Skipped != 1 {
		t.Fatal("counts differ")
	}
	if doc.Suites[0].Cases[0].Failures[0].Text != "config.json:1\nReview configuration." {
		t.Fatal("location or remediation missing")
	}
	if doc.Suites[1].Cases[5].Skipped == nil {
		t.Fatal("unassessed rule passed")
	}
}

func TestJUnitThresholdsAndGaps(t *testing.T) {
	for level, count := range map[string]int{"critical": 1, "high": 2, "medium": 3, "low": 4, "none": 0} {
		res, selected := ciFixture(t)
		var run map[string]any
		if err := json.Unmarshal(res.Run, &run); err != nil {
			t.Fatal(err)
		}
		run["fail_on"] = level
		res.Run, _ = json.Marshal(run)
		doc := decodeJUnit(t, ciRender(t, "junit", res, selected))
		if doc.Suites[0].Failures != count {
			t.Fatalf("%s: %d failures", level, doc.Suites[0].Failures)
		}
	}
	for _, mode := range []string{"incomplete", "unknown rule selection", "broad gap", "multiple findings"} {
		t.Run(mode, func(t *testing.T) {
			res, selected := ciFixture(t)
			switch mode {
			case "incomplete":
				res.Run = []byte(`{"complete":false,"fail_on":"high"}`)
			case "unknown rule selection":
				selected = nil
			case "broad gap":
				res.NotAssessed[0].RuleID = ""
			case "multiple findings":
				f := res.Findings[0]
				f.ID = "f_000000000099"
				res.Findings = append(res.Findings, f)
			}
			doc := decodeJUnit(t, ciRender(t, "junit", res, selected))
			switch mode {
			case "multiple findings":
				if len(doc.Suites[0].Cases[0].Failures) != 2 || doc.Suites[0].Failures != 2 {
					t.Fatal("failures must count cases, retaining each finding")
				}
			case "broad gap":
				if doc.Suites[1].Skipped != 7 {
					t.Fatal("broad gap passed")
				}
			default:
				for _, suite := range doc.Suites {
					for _, c := range suite.Cases {
						if len(c.Failures) == 0 && c.Skipped == nil {
							t.Fatal("absent evidence passed")
						}
					}
				}
			}
		})
	}
}

// TestJUnitUnnamedRuleRefused: a selected rule without an id cannot become a
// passing test case without a name.
func TestJUnitUnnamedRuleRefused(t *testing.T) {
	res, selected := ciFixture(t)
	selected["acme/b"][0].ID = ""
	if data, err := RenderJUnit(res, selected); !errors.Is(err, ErrInvalid) || len(data) != 0 {
		t.Fatalf("%d bytes, error %v; want none and ErrInvalid", len(data), err)
	}
}

// TestJUnitUnknownUnitRefused: a rule selection or a not-assessed record of a
// unit that the result does not list is refused, not dropped: dropping the
// record would let its rule pass.
func TestJUnitUnknownUnitRefused(t *testing.T) {
	for name, change := range map[string]func(*schema.Result, map[string][]RuleInfo){
		"selection": func(_ *schema.Result, selected map[string][]RuleInfo) {
			selected["acme/absent"] = []RuleInfo{{ID: "SCN-101"}}
		},
		"not assessed": func(res *schema.Result, _ map[string][]RuleInfo) {
			res.NotAssessed[0].Unit = "acme/absent"
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, selected := ciFixture(t)
			change(&res, selected)
			if data, err := RenderJUnit(res, selected); !errors.Is(err, ErrInvalid) || len(data) != 0 {
				t.Fatalf("%d bytes, error %v; want none and ErrInvalid", len(data), err)
			}
		})
	}
}
