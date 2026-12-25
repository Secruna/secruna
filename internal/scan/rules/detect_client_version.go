// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// ClientAdvisory is one entry of the feed's client_advisories
// (scan-engine §8.8): a client version range with a public advisory.
type ClientAdvisory struct {
	Client       string `json:"client" yaml:"client"`
	AdvisoryID   string `json:"advisory_id" yaml:"advisory_id"`
	FixedIn      string `json:"fixed_in" yaml:"fixed_in"`
	IntroducedIn string `json:"introduced_in,omitempty" yaml:"introduced_in"`
	Severity     string `json:"severity" yaml:"severity"`
	SourceURL    string `json:"source_url" yaml:"source_url"`
}

// ClientVersionAdvisory is the client_version_advisory detector of SCN-707
// (scan-engine §4.9, catalogue SCN-707): the version of each client node
// against the feed's client advisories for that client.
type ClientVersionAdvisory struct{}

// Name implements Detector.
func (ClientVersionAdvisory) Name() string { return "client_version_advisory" }

// Version implements Detector.
func (ClientVersionAdvisory) Version() int { return 1 }

// Kinds implements Detector.
func (ClientVersionAdvisory) Kinds() []string { return []string{"client"} }

// CheckParams implements Detector.
func (ClientVersionAdvisory) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: client_version_advisory accepts no params")
	}
	return nil
}

// resultNotRecognised is the result evidence of a version that does not
// follow the client's scheme; the rule reports it as info, never vulnerable.
const resultNotRecognised = "version not recognised"

// Detect implements Detector. For each client node with at least one
// advisory: an Unknown version is not assessed; a version outside the
// client's scheme is one "version not recognised" hit per advisory; a
// version at or above introduced_in (when set) and below fixed_in is a hit.
// An advisory whose versions do not parse is not assessed, never "no match".
// A client without an advisory gives no record, even when its version is
// Unknown: there is nothing to compare. UserNodes is not read: the user unit
// judges its own client nodes.
func (ClientVersionAdvisory) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	if in.Feed == nil {
		out.Unassessed = []Unassessed{{Reason: reasonUnsupported, Detail: "feed"}}
		return out, nil
	}
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	for i, n := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		if n.Kind != "client" {
			continue
		}
		var advisories []ClientAdvisory
		for _, a := range in.Feed.ClientAdvisories {
			if a.Client == n.Client {
				advisories = append(advisories, a)
			}
		}
		if len(advisories) == 0 {
			continue
		}
		path := clientLocation(n)
		if path == "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Reason: reasonUnsupported, Detail: "no location"})
			continue
		}
		field, _ := n.Root().Get("version")
		installed, ok := field.Str()
		if !ok {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: path, Reason: reasonUnsupported, Detail: "version unknown"})
			continue
		}
		for _, a := range advisories {
			result, judged := judgeClientVersion(installed, a)
			switch {
			case !judged:
				out.Unassessed = append(out.Unassessed, Unassessed{Path: path, Reason: reasonUnsupported, Detail: "advisory not comparable"})
			case result != "":
				out.Hits = append(out.Hits, clientHit(i, n.Client, path, installed, a, result))
			}
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason), strings.Compare(a.Detail, b.Detail))
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// judgeClientVersion returns the result of one advisory for an installed
// version: "" when not affected, resultNotRecognised when the version does not
// follow the scheme, or "below fixed_in …". judged is false when the
// advisory's own versions do not follow the scheme.
func judgeClientVersion(installed string, a ClientAdvisory) (result string, judged bool) {
	if !clientScheme(a.FixedIn) || (a.IntroducedIn != "" && !clientScheme(a.IntroducedIn)) {
		return "", false
	}
	if !clientScheme(installed) {
		return resultNotRecognised, true
	}
	if a.IntroducedIn != "" {
		if c, _ := compareSemver(installed, a.IntroducedIn); c < 0 {
			return "", true
		}
	}
	if c, _ := compareSemver(installed, a.FixedIn); c >= 0 {
		return "", true
	}
	return "below fixed_in " + a.FixedIn + " of " + a.AdvisoryID, true
}

// clientScheme reports a version of the one scheme applied to every client
// (project decision): strict numeric MAJOR.MINOR.PATCH, without a pre-release
// or build suffix.
func clientScheme(v string) bool {
	s, err := parseSemver(v)
	return err == nil && len(s.pre) == 0 && !strings.Contains(v, "+")
}

// clientLocation is the first relative configuration path of a client node
// in sorted order: the file the client was detected by. A client known only
// from absolute (managed) paths has none.
func clientLocation(n model.Node) string {
	paths, _ := n.Root().Get("config_paths")
	var rel []string
	for _, p := range paths.Items() {
		if s, ok := p.Str(); ok && s != "" && !strings.HasPrefix(s, "/") && (len(s) <= 1 || s[1] != ':') {
			rel = append(rel, s)
		}
	}
	if len(rel) == 0 {
		return ""
	}
	return slices.Min(rel)
}

func clientHit(i int, client, path, installed string, a ClientAdvisory, result string) DetectHit {
	var none model.Loc
	str := func(v string) model.Value { return model.NewString(v, "", none) }
	return DetectHit{
		Subject: i, Location: Location{Path: path},
		Evidence: map[string]model.Value{
			"client": str(client), "installed_version": str(installed), "advisory_id": str(a.AdvisoryID),
			"fixed_in": str(a.FixedIn), "source_url": str(a.SourceURL), "result": str(result),
		},
	}
}
