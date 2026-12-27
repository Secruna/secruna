// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// Feed is the known-bad feed as the feed_match and client_version_advisory
// detectors read it (scan-engine §8.8): the verified payload's version,
// publication time, entries and client advisories. internal/cli builds it
// from a feed.Snapshot, because this package cannot import internal/scan/feed.
// Read-only.
type Feed struct {
	Version     int         `json:"feed_version" yaml:"feed_version"`
	PublishedAt string      `json:"published_at" yaml:"published_at"`
	Entries     []FeedEntry `json:"entries" yaml:"entries"`
	// ClientAdvisories are client_advisories, read by client_version_advisory (SCN-707).
	ClientAdvisories []ClientAdvisory `json:"client_advisories,omitempty" yaml:"client_advisories"`
}

// FeedEntry is one entry of the feed.
type FeedEntry struct {
	ID         string          `json:"id" yaml:"id"`
	Kind       string          `json:"kind" yaml:"kind"`     // malicious, vulnerable
	Status     string          `json:"status" yaml:"status"` // active, withdrawn
	SourceURLs []string        `json:"source_urls" yaml:"source_urls"`
	Match      []FeedCondition `json:"match" yaml:"match"`
}

// FeedCondition is one match condition of an entry; the fields of its Type
// are set.
type FeedCondition struct {
	Type       string      `json:"type" yaml:"type"` // package, launch_id, artifact_digest, url_host
	Ecosystem  string      `json:"ecosystem,omitempty" yaml:"ecosystem"`
	Name       string      `json:"name,omitempty" yaml:"name"`
	Affected   []FeedRange `json:"affected,omitempty" yaml:"affected"`
	Versions   []string    `json:"versions,omitempty" yaml:"versions"`
	LaunchID   string      `json:"launch_id,omitempty" yaml:"launch_id"`
	Digest     string      `json:"digest,omitempty" yaml:"digest"`
	Host       string      `json:"host,omitempty" yaml:"host"`
	PathPrefix string      `json:"path_prefix,omitempty" yaml:"path_prefix"`
}

// FeedRange is one OSV-style range: introduced, and fixed or last_affected.
type FeedRange struct {
	Introduced   string `json:"introduced" yaml:"introduced"`
	Fixed        string `json:"fixed,omitempty" yaml:"fixed"`
	LastAffected string `json:"last_affected,omitempty" yaml:"last_affected"`
}

// KnownBadFeed is the feed_match detector of SCN-503 (scan-engine §8.8).
type KnownBadFeed struct{}

// Name implements Detector.
func (KnownBadFeed) Name() string { return "feed_match" }

// Version implements Detector.
func (KnownBadFeed) Version() int { return 3 }

// Kinds implements Detector.
func (KnownBadFeed) Kinds() []string { return []string{"mcp_server"} }

// CheckParams implements Detector.
func (KnownBadFeed) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: feed_match accepts no params")
	}
	return nil
}

// Confidence of a match (scan-engine §8.8): "" is the rule default (high).
const (
	feedUnpinned   = "medium"
	feedAnyVersion = "low"
)

// feedVerdict is the outcome of one condition on one server: matched with
// a confidence, or not judged with a detail ("" when judged).
type feedVerdict struct {
	match      bool
	confidence string
	unassessed string
	condition  string // type of the matching condition, match_type of the evidence
}

// feedServer is what the conditions read of one mcp_server node.
type feedServer struct {
	pkg                    model.Value
	manager, name, version string
	pinned                 bool
	launch, host, url      model.Value
}

func readFeedServer(n model.Node) feedServer {
	get := func(v model.Value, key string) model.Value { x, _ := v.Get(key); return x }
	str := func(v model.Value) string { s, _ := v.Str(); return s }
	root := n.Root()
	s := feedServer{pkg: get(root, "package"), launch: get(root, "launch_id"), host: get(root, "url_host"), url: get(root, "url")}
	if s.pkg.Kind() == model.KindMap {
		s.manager, s.name, s.version = str(get(s.pkg, "manager")), str(get(s.pkg, "name")), str(get(s.pkg, "version"))
		s.pinned, _ = get(s.pkg, "pinned").Bool()
	}
	return s
}

// Detect implements Detector. One hit per server and active entry with at
// least one matching condition, at the highest confidence of its conditions.
// A condition that needs an Unknown field or versions it cannot order is not
// assessed for the server's file, never "no match".
func (KnownBadFeed) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	if in.Feed == nil {
		out.Unassessed = []Unassessed{{Reason: reasonUnsupported, Detail: "feed"}}
		return out, nil
	}
	if len(in.Feed.Entries) == 0 {
		// Nothing was compared: "no finding" would claim more than that.
		out.Unassessed = []Unassessed{{Reason: reasonUnsupported, Detail: "feed without entries"}}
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
		if n.Kind != "mcp_server" {
			continue
		}
		s := readFeedServer(n)
		for _, e := range in.Feed.Entries {
			if e.Status != "active" || (e.Kind != "malicious" && e.Kind != "vulnerable") {
				continue
			}
			best := feedVerdict{}
			for _, c := range e.Match {
				v := c.judge(s)
				v.condition = c.Type
				if v.unassessed != "" {
					out.Unassessed = append(out.Unassessed, Unassessed{Path: n.File, Reason: reasonUnparsed, Detail: v.unassessed})
				}
				if v.match && (!best.match || confidenceRank(v.confidence) > confidenceRank(best.confidence)) {
					best = v
				}
			}
			if best.match {
				out.Hits = append(out.Hits, feedHit(i, n, s, e, best, in.Feed))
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

func confidenceRank(c string) int {
	return map[string]int{feedAnyVersion: 0, feedUnpinned: 1, "": 2}[c]
}

func feedHit(i int, n model.Node, s feedServer, e FeedEntry, v feedVerdict, f *Feed) DetectHit {
	var none model.Loc
	str := func(v string) model.Value { return model.NewString(v, "", none) }
	orNull := func(v string) model.Value {
		if v == "" {
			return model.NewNull(none)
		}
		return str(v)
	}
	name, _ := n.Root().Get("name")
	serverName, _ := name.Str()
	key, _ := n.Root().Get("key")
	pointer, _ := key.Str()
	if n.PrivacyRestricted {
		pointer = ""
	}
	source := ""
	if len(e.SourceURLs) > 0 {
		source = e.SourceURLs[0]
	}
	date := f.PublishedAt
	if len(date) >= len("2006-01-02") {
		date = date[:len("2006-01-02")]
	}
	return DetectHit{
		Subject: i, Location: Location{Path: n.File, Line: name.Loc().Line, Pointer: pointer}, Confidence: v.confidence,
		Evidence: map[string]model.Value{
			"server": str(serverName), "package": orNull(s.name), "resolved_version": orNull(s.version),
			"match_type": str(v.condition), "feed_entry_id": str(e.ID), "feed_kind": str(e.Kind),
			"feed_version": model.NewInt(int64(f.Version), none), "feed_date": str(date), "source_url": orNull(source),
		},
	}
}

// judge applies one condition to one server.
func (c FeedCondition) judge(s feedServer) feedVerdict {
	switch c.Type {
	case "package":
		return c.judgePackage(s)
	case "launch_id":
		return exact(s.launch, "launch_id", func(v string) bool { return v == c.LaunchID })
	case "artifact_digest":
		if s.pkg.IsUnknown() {
			return feedVerdict{unassessed: "package unknown"}
		}
		return feedVerdict{match: s.manager == "oci" && s.version != "" && s.version == c.Digest}
	case "url_host":
		v := exact(s.host, "url_host", c.hostMatches)
		if !v.match || c.PathPrefix == "" {
			return v
		}
		prefix, ok := normalPath(c.PathPrefix, true)
		if !ok {
			return feedVerdict{unassessed: "path prefix not comparable"}
		}
		raw, isStr := s.url.Str()
		escaped, parsed := escapedURLPath(raw)
		path, ok := normalPath(cmp.Or(escaped, "/"), false)
		if !isStr || !parsed || !ok {
			return feedVerdict{unassessed: "url unknown"}
		}
		return feedVerdict{match: strings.HasPrefix(path, prefix)}
	}
	return feedVerdict{} // unknown condition type: the condition is inert
}

// normalPath brings an escaped URL path to one spelling, so that another
// spelling of a listed path still matches: percent escapes are decoded, except
// those of "/" and "%", which are data and not a separator or an escape; then
// "." and ".." segments are removed (RFC 3986 §5.2.4). Case is kept: paths are
// case-sensitive. In a prefix the last segment is partial ("/." begins
// "/.well-known"), so it is never a dot segment. ok is false for a path that
// does not begin with "/" or has an invalid escape.
func normalPath(p string, prefix bool) (path string, ok bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(p); i++ {
		if p[i] != '%' {
			b.WriteByte(p[i])
			continue
		}
		if i+2 >= len(p) {
			return "", false
		}
		n, err := strconv.ParseUint(p[i+1:i+3], 16, 8)
		if err != nil {
			return "", false
		}
		switch n {
		case '/':
			b.WriteString("%2F")
		case '%':
			b.WriteString("%25")
		default:
			b.WriteByte(byte(n))
		}
		i += 2
	}
	segments := strings.Split(b.String(), "/")
	var out []string
	for i, seg := range segments {
		last := i == len(segments)-1
		if (seg != "." && seg != "..") || (last && prefix) {
			out = append(out, seg)
			continue
		}
		if seg == ".." && len(out) > 0 {
			out = out[:len(out)-1]
		}
		if last {
			out = append(out, "")
		}
	}
	return "/" + strings.Join(out, "/"), true
}

// exact matches a string field; null never matches, Unknown is not judged.
func exact(v model.Value, field string, ok func(string) bool) feedVerdict {
	if v.IsUnknown() {
		return feedVerdict{unassessed: field + " unknown"}
	}
	s, isStr := v.Str()
	return feedVerdict{match: isStr && s != "" && ok(s)}
}

// hostMatches: "*.x" matches sub-domains of x at any depth, not x itself;
// any other host matches only itself. Hosts compare in lower case without a
// trailing dot on either side; an empty, "*" or "*." feed host never matches.
func (c FeedCondition) hostMatches(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	want := strings.TrimSuffix(strings.ToLower(c.Host), ".")
	if host == "" || want == "" || want == "*" {
		return false
	}
	if suffix, ok := strings.CutPrefix(want, "*"); ok {
		return strings.HasPrefix(suffix, ".") && len(suffix) > 1 && strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == want
}

func (c FeedCondition) judgePackage(s feedServer) feedVerdict {
	if s.pkg.IsUnknown() {
		return feedVerdict{unassessed: "package unknown"}
	}
	if s.manager != c.Ecosystem || !samePackage(c.Ecosystem, s.name, c.Name) {
		return feedVerdict{}
	}
	switch {
	case len(c.Affected) == 0 && len(c.Versions) == 0:
		return feedVerdict{match: true, confidence: feedAnyVersion}
	case !s.pinned || s.version == "":
		return feedVerdict{match: true, confidence: feedUnpinned}
	case slices.Contains(c.Versions, s.version):
		return feedVerdict{match: true}
	}
	compare := versionComparator(c.Ecosystem)
	if compare == nil {
		// OCI has digests only; no other ecosystem has an ordering.
		if len(c.Affected) > 0 {
			return feedVerdict{unassessed: "ecosystem has no version ordering"}
		}
		// Two digests differ or not; a listed tag says nothing about the
		// pinned digest.
		if slices.ContainsFunc(c.Versions, func(v string) bool { return !strings.HasPrefix(v, "sha256:") }) {
			return feedVerdict{unassessed: "version not comparable"}
		}
		return feedVerdict{}
	}
	// Exact versions by the ecosystem's equality (SemVer build metadata
	// ignored, PEP 440 and NuGet normalised), then ranges. A match wins;
	// otherwise a version or bound that cannot be compared is not assessed,
	// never "no finding".
	ordered := true
	for _, fv := range c.Versions {
		d, err := compare(s.version, fv)
		if err != nil {
			ordered = false
			continue
		}
		if d == 0 {
			return feedVerdict{match: true}
		}
	}
	for _, r := range c.Affected {
		in, err := r.contains(s.version, compare)
		if err != nil {
			ordered = false
			continue
		}
		if in {
			return feedVerdict{match: true}
		}
	}
	if !ordered {
		return feedVerdict{unassessed: "version not comparable"}
	}
	return feedVerdict{}
}

// samePackage compares canonical names: npm and NuGet in lower case, others
// as written.
func samePackage(ecosystem, a, b string) bool {
	if ecosystem == "npm" || ecosystem == "nuget" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// versionComparator is the ordering of an ecosystem's versions
// (scan-engine §8.8): npm by SemVer 2.0.0 precedence, PyPI by PEP 440, NuGet
// by NuGet version ordering. Any other ecosystem has none (nil).
func versionComparator(ecosystem string) func(a, b string) (int, error) {
	switch ecosystem {
	case "npm":
		return compareSemver
	case "pypi":
		return comparePEP440
	case "nuget":
		return compareNuGet
	}
	return nil
}

// contains reports introduced <= v and v < fixed or v <= last_affected, by
// the ecosystem's ordering compare; introduced "0" is the first version, so
// a pre-release of 0 is inside too. A version or bound that compare cannot
// parse is an error.
func (r FeedRange) contains(v string, compare func(a, b string) (int, error)) (bool, error) {
	if r.Introduced != "0" {
		c, err := compare(v, r.Introduced)
		if err != nil || c < 0 {
			return false, err
		}
	} else if _, err := compare(v, v); err != nil {
		return false, err
	}
	if r.Fixed != "" {
		c, err := compare(v, r.Fixed)
		if err != nil || c >= 0 {
			return false, err
		}
	}
	if r.LastAffected != "" {
		c, err := compare(v, r.LastAffected)
		if err != nil || c > 0 {
			return false, err
		}
	}
	return true, nil
}
