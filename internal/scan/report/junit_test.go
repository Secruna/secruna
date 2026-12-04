// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"encoding/xml"
	"testing"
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

func decodeJUnit(t *testing.T, data []byte) junitDocument {
	t.Helper()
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
