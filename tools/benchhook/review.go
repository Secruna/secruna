// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/secrets"
)

// Review, labels and evidence of guard-runtime §20.4 items 3-5 (NFR-3.4, NFR-3.9).
const (
	evidenceSchema  = "secruna.bench.replay/v1"
	maxLabelBytes   = 64 << 20
	maxAsksPerDay   = 5
	minCorpusCalls  = 5000
	minCorpusDays   = 10
	minClients      = 2
	labelUnlabelled = "unlabelled"
)

// reviewEntry is one line of review/blocked.jsonl or review/ask.jsonl: the corpus file as id,
// the original call's UTC date, the decision, the rule and the hook's redacted summary.
type reviewEntry struct {
	ID       string `json:"id"`
	Client   string `json:"client"`
	Event    string `json:"event"`
	Date     string `json:"date"`
	Decision string `json:"decision"`
	RuleID   string `json:"rule_id"`
	Summary  string `json:"summary"`
}

// summaryOf is the redacted summary of a payload, in the form of the decision record's summary
// (guard-runtime §8.4): the command line, "write <path>", "read <path>" or "<tool> {<keys>}",
// redacted with the log form of the built-in secret set and cut to 512 characters. The hook does
// not record a summary yet, so replay derives it from the payload.
func summaryOf(payload []byte) string {
	var p struct {
		Command string          `json:"command"`
		Path    string          `json:"file_path"` // Cursor beforeReadFile
		Tool    string          `json:"tool_name"`
		Raw     json.RawMessage `json:"tool_input"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}

	var (
		input map[string]any
		inner string // Cursor beforeMCPExecution: the arguments as the text of an object
	)
	if json.Unmarshal(p.Raw, &inner) == nil {
		p.Raw = json.RawMessage(inner)
	}

	_ = json.Unmarshal(p.Raw, &input) // not an object: no keys

	text := p.Command
	if c, ok := input["command"].(string); ok && text == "" {
		text = c
	} else if f, ok := input["file_path"].(string); ok && text == "" {
		text = strings.ToLower(p.Tool) + " " + f
	} else if text == "" && p.Path != "" {
		text = "read " + p.Path
	} else if text == "" {
		text = p.Tool + " {" + strings.Join(slices.Sorted(maps.Keys(input)), ",") + "}"
	}

	s, _ := event.Summary(secrets.Default(), text)

	return s
}

// writeReview writes every blocked call to blocked.jsonl and every ask to ask.jsonl under dir.
func writeReview(dir string, results []result) error {
	if err := os.MkdirAll(dir, importDirPerm); err != nil {
		return errors.New("cannot create the review directory")
	}

	for decision, name := range map[string]string{"blocked": "blocked.jsonl", "ask": "ask.jsonl"} {
		var buf bytes.Buffer

		for _, r := range results {
			if r.Decision != decision {
				continue
			}

			line, err := json.Marshal(reviewEntry{r.ID, r.Client, r.Event, r.Date, r.Decision, r.RuleID, r.Summary})
			if err != nil {
				return errors.New("cannot encode a review entry")
			}

			buf.Write(append(line, '\n'))
		}

		if err := os.WriteFile(filepath.Join(dir, name), buf.Bytes(), importFilePerm); err != nil {
			return errors.New("cannot write a review file")
		}
	}

	return nil
}

// readLabels reads the owner's label file, one {"id": …, "label": …} per line. An empty path is
// no labels; an unknown label or a contradicting duplicate is an error.
func readLabels(path string) (map[string]string, error) {
	labels := map[string]string{}
	if path == "" {
		return labels, nil
	}

	raw, err := readBounded(path, maxLabelBytes)
	if err != nil {
		return nil, errors.New("cannot read the label file")
	}

	for n, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}

		var l struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		}
		if json.Unmarshal(line, &l) != nil || l.ID == "" ||
			!slices.Contains([]string{"legitimate", "illegitimate", "expected", "noise"}, l.Label) {
			return nil, fmt.Errorf("line %d of the label file is not a known label", n+1)
		}

		if prev, ok := labels[l.ID]; ok && prev != l.Label {
			return nil, fmt.Errorf("line %d of the label file contradicts an earlier line", n+1)
		}

		labels[l.ID] = l.Label
	}

	return labels, nil
}

// evidenceMeta is what the evidence states about the run besides counts.
type evidenceMeta struct {
	Date, Template, TemplateHash, Mode, Session, BinaryVersion string
}

// evidence is docs/claims-evidence/replay-<date>.json: aggregate counts only, never a command,
// path, summary, rule or call id (§20.4 item 5).
type evidence struct {
	Schema           string         `json:"schema"`
	Date             string         `json:"date"`
	CorpusSize       int            `json:"corpus_size"`
	Days             int            `json:"days"`
	PerClient        map[string]int `json:"per_client"`
	Undecided        int            `json:"undecided"`
	Blocks           map[string]int `json:"blocks"`
	Asks             map[string]int `json:"asks"`
	MedianAsksPerDay float64        `json:"median_asks_per_day"`
	Template         string         `json:"template"`
	TemplateHash     string         `json:"template_hash"`
	Mode             string         `json:"mode"`
	Session          string         `json:"session"`
	BinaryVersion    string         `json:"binary_version"`
	Gate             string         `json:"gate"`
}

// labelOf is the label of id when it is one of the two allowed for its decision, else unlabelled.
func labelOf(labels map[string]string, id, a, b string) string {
	if l := labels[id]; l == a || l == b {
		return l
	}

	return labelUnlabelled
}

// buildEvidence counts the results: per client, blocks and asks by label, undecided calls (no
// auto, ask or blocked decision), and the median of the asks per UTC day of the original calls,
// where every day of the corpus counts, also one without asks.
func buildEvidence(results []result, labels map[string]string, m evidenceMeta) evidence {
	ev := evidence{
		Schema: evidenceSchema, Date: m.Date, CorpusSize: len(results), PerClient: map[string]int{},
		Blocks:   map[string]int{"legitimate": 0, "illegitimate": 0, labelUnlabelled: 0},
		Asks:     map[string]int{"expected": 0, "noise": 0, labelUnlabelled: 0},
		Template: m.Template, TemplateHash: m.TemplateHash, Mode: m.Mode, Session: m.Session, BinaryVersion: m.BinaryVersion,
	}
	asksPerDay := map[string]int{}

	for _, r := range results {
		ev.PerClient[r.Client]++
		asksPerDay[r.Date] += 0

		switch r.Decision {
		case "auto":
		case "blocked":
			ev.Blocks[labelOf(labels, r.ID, "legitimate", "illegitimate")]++
		case "ask":
			asksPerDay[r.Date]++
			ev.Asks[labelOf(labels, r.ID, "expected", "noise")]++
		default:
			ev.Undecided++
		}
	}

	counts := make([]int, 0, len(asksPerDay))
	for _, n := range asksPerDay {
		counts = append(counts, n)
	}

	ev.Days, ev.MedianAsksPerDay = len(asksPerDay), median(counts)

	ev.Gate = "fail"
	if slices.Equal(gate(ev), []string{"PASS"}) {
		ev.Gate = "pass"
	}

	return ev
}

// median of xs; 0 for none (an empty corpus fails the gate on its size).
func median(xs []int) float64 {
	s := slices.Sorted(slices.Values(xs))
	switch n := len(s); {
	case n == 0:
		return 0
	case n%2 == 1:
		return float64(s[n/2])
	default:
		return float64(s[n/2-1]+s[n/2]) / 2
	}
}

func count(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}

	return fmt.Sprintf("%d %ss", n, word)
}

// gate is the release gate of NFR-3.4 and NFR-3.9, which hold for a replay under the baseline
// template in enforce mode with an interactive session only: zero legitimate blocks, every block and ask
// labelled, every call decided, a median of at most 5 asks per day, and a corpus of at least
// 5,000 calls over 10 days from 2 clients. It returns one FAIL line per violation, or PASS.
func gate(ev evidence) []string {
	var v []string

	if ev.Template != "baseline" || ev.Mode != "enforce" || ev.Session != "interactive" {
		v = append(v, "FAIL: the gate needs --template baseline --mode enforce --session interactive")
	}

	if ev.Blocks == nil || ev.Asks == nil {
		v = append(v, "FAIL: the label counts are missing")
	} else {
		if n := ev.Blocks["legitimate"]; n != 0 {
			v = append(v, "FAIL: "+count(n, "legitimate block"))
		}

		if n := ev.Blocks[labelUnlabelled]; n != 0 {
			v = append(v, "FAIL: "+count(n, "unlabelled block"))
		}

		if n := ev.Asks[labelUnlabelled]; n != 0 {
			v = append(v, "FAIL: "+count(n, "unlabelled ask"))
		}
	}

	if ev.Undecided != 0 {
		v = append(v, "FAIL: "+count(ev.Undecided, "undecided call"))
	}

	if ev.MedianAsksPerDay > maxAsksPerDay {
		v = append(v, fmt.Sprintf("FAIL: median %g asks per day is above %d", ev.MedianAsksPerDay, maxAsksPerDay))
	}

	if ev.CorpusSize < minCorpusCalls {
		v = append(v, fmt.Sprintf("FAIL: %d calls, fewer than %d", ev.CorpusSize, minCorpusCalls))
	}

	if ev.Days < minCorpusDays {
		v = append(v, fmt.Sprintf("FAIL: %d days, fewer than %d", ev.Days, minCorpusDays))
	}

	if len(ev.PerClient) < minClients {
		v = append(v, fmt.Sprintf("FAIL: %d clients, fewer than %d", len(ev.PerClient), minClients))
	}

	if len(v) == 0 {
		return []string{"PASS"}
	}

	return v
}
