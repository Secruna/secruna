// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// Publication metadata is explicit: generation never consults the clock.
const (
	publishedAt = "2026-11-26T00:00:00.000Z"
	feedVersion = 4
)

// The generated files, below outputDir.
const (
	outputDir    = "internal/scan/feed/embedded"
	payloadFile  = "feed.gen.json"
	envelopeFile = "feed.gen.dsse.json"
)

// maxPayload bounds the replaced payload; "secruna feed update" accepts no larger feed.
const maxPayload = 5 << 20

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err := generate(ctx, os.Stdout)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(ctx context.Context, stdout io.Writer) error {
	payload, err := assemble(ctx, os.DirFS("feed"))
	if err != nil {
		return err
	}
	if err := checkReplaced(os.DirFS(outputDir), payload); err != nil {
		return err
	}
	envelope, err := seal(payload)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("feed: cancelled: %w", err)
	}
	if err := writeOutputs(outputDir, payload, envelope); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "feed: schema validated; test-key signature verified; generated payload and envelope")
	return nil
}

// checkReplaced compares payload with the generated payload in dir that it replaces. Changed content needs a
// higher feed_version, because a device ignores a feed whose version it already has, and an entry is withdrawn,
// never removed, so that a newer feed explains why a match disappeared. A client advisory may be removed: the
// format has no withdrawn state for it. Without a readable replaced payload nothing can be compared: refuse.
func checkReplaced(dir fs.FS, payload []byte) error {
	invalid := errors.New("feed: replaced payload is absent or invalid; restore the committed file")
	f, err := dir.Open(payloadFile)
	if err != nil {
		return invalid
	}
	defer func() { _ = f.Close() }()
	replaced, err := io.ReadAll(io.LimitReader(f, maxPayload+1))
	if err != nil || len(replaced) > maxPayload || schema.Validate(schema.FeedV1, replaced) != nil {
		return invalid
	}
	if bytes.Equal(replaced, payload) {
		return nil
	}
	type content struct {
		Version   int64  `json:"feed_version"`
		Published string `json:"published_at"`
		Entries   []struct {
			ID string `json:"id"`
		} `json:"entries"`
	}
	var before, after content
	if json.Unmarshal(replaced, &before) != nil {
		return invalid
	}
	if err := json.Unmarshal(payload, &after); err != nil {
		return errors.New("feed: cannot read the new payload")
	}
	if after.Version <= before.Version {
		return errors.New("feed: content changed without a higher feed_version")
	}
	if after.Published < before.Published { // one fixed-width UTC format, enforced by the schema
		return errors.New("feed: published_at is earlier than in the replaced feed")
	}
	kept := map[string]bool{}
	for _, e := range after.Entries {
		kept[e.ID] = true
	}
	for _, e := range before.Entries {
		if !kept[e.ID] {
			return errors.New("feed: an entry was removed; withdraw it with status: withdrawn")
		}
	}
	return nil
}

// writeOutputs replaces the generated pair. Both files are complete on disk before the first one is replaced;
// when the envelope cannot be replaced, the new payload is removed, so that a failed run leaves the old pair or
// a visibly incomplete one, never a new payload beside an old envelope.
func writeOutputs(dir string, payload, envelope []byte) error {
	stagedPayload, err := stage(dir, payload)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(stagedPayload) }() // no file is left there after the rename
	stagedEnvelope, err := stage(dir, envelope)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(stagedEnvelope) }()

	target := filepath.Join(dir, payloadFile)
	if err := os.Rename(stagedPayload, target); err != nil {
		return fmt.Errorf("feed: replace generated payload: %w", err)
	}
	if err := os.Rename(stagedEnvelope, filepath.Join(dir, envelopeFile)); err != nil {
		return errors.Join(fmt.Errorf("feed: replace generated envelope: %w", err), os.Remove(target))
	}
	return nil
}

// stage writes data to a temporary file in dir and returns its path.
func stage(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".feed-*.tmp")
	if err != nil {
		return "", fmt.Errorf("feed: write generated output: %w", err)
	}
	_, werr := f.Write(data)
	merr := f.Chmod(0o644) // committed, non-secret files; CreateTemp makes them 0600
	if err := errors.Join(werr, merr, f.Close()); err != nil {
		return "", errors.Join(fmt.Errorf("feed: write generated output: %w", err), os.Remove(f.Name()))
	}
	return f.Name(), nil
}

func assemble(ctx context.Context, files fs.FS) ([]byte, error) {
	entries := []map[string]any{}
	advisories := []map[string]any{}
	visited := 0
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("feed: cannot enumerate input")
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("feed: cancelled: %w", err)
		}
		visited++
		if visited > 4096 || (!d.IsDir() && !d.Type().IsRegular()) {
			return errors.New("feed: directory limit or non-regular input")
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") {
			return errors.New("feed: unexpected input extension")
		}
		if len(entries)+len(advisories) >= 1000 {
			return errors.New("feed: too many entries")
		}
		doc, err := readEntry(ctx, files, path)
		if err != nil {
			return err
		}
		id, _ := doc["id"].(string)
		if id != "" && path == "entries/"+id+".yaml" {
			urls, ok := doc["source_urls"].([]any)
			if !ok || len(urls) == 0 {
				return errors.New("feed: source URLs required")
			}
			for _, u := range urls {
				if !publicURL(u) {
					return errors.New("feed: public source URL required")
				}
			}
			entries = append(entries, doc)
			return nil
		}
		client, _ := doc["client"].(string)
		advisoryID, _ := doc["advisory_id"].(string)
		fixed, _ := doc["fixed_in"].(string)
		if client == "" || advisoryID == "" || path != "advisories/"+client+"/"+advisoryID+".yaml" || strings.TrimSpace(fixed) == "" || !publicURL(doc["source_url"]) {
			return errors.New("feed: advisory path, fixed_in and public source URL required")
		}
		advisories = append(advisories, doc)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("feed: no entries")
	}
	slices.SortFunc(entries, func(a, b map[string]any) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	slices.SortFunc(advisories, func(a, b map[string]any) int {
		return strings.Compare(a["client"].(string)+"/"+a["advisory_id"].(string), b["client"].(string)+"/"+b["advisory_id"].(string))
	})
	payload, err := canon.Marshal(map[string]any{
		"schema": "secruna.feed/v1", "feed_version": feedVersion, "published_at": publishedAt,
		"entries": entries, "client_advisories": advisories,
	})
	if err != nil {
		return nil, errors.New("feed: cannot canonicalize payload")
	}
	if err := schema.Validate(schema.FeedV1, payload); err != nil {
		return nil, errors.New("feed: payload violates schema")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("feed: cancelled: %w", err)
	}
	return payload, nil
}

func readEntry(ctx context.Context, files fs.FS, path string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("feed: cancelled: %w", err)
	}
	f, err := files.Open(path)
	if err != nil {
		return nil, errors.New("feed: cannot open entry")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(b) > 64<<10 {
		return nil, errors.New("feed: unreadable or oversized entry")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		return nil, errors.New("feed: invalid YAML")
	}
	if err := bounded(&node, 0); err != nil {
		return nil, err
	}
	var trailing yaml.Node
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("feed: multiple YAML documents")
	}
	var doc map[string]any
	if err := node.Decode(&doc); err != nil || doc == nil {
		return nil, errors.New("feed: invalid entry object")
	}
	return doc, nil
}

func bounded(n *yaml.Node, depth int) error {
	if depth > 32 || n.Kind == yaml.AliasNode {
		return errors.New("feed: YAML depth or alias limit")
	}
	for _, child := range n.Content {
		if err := bounded(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func publicURL(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	// A public DNS top-level label starts with a letter. Numeric and hex
	// endings also catch shorthand IPv4 forms that net.ParseIP does not parse.
	tld := host[strings.LastIndexByte(host, '.')+1:]
	if tld[0] < 'a' || tld[0] > 'z' {
		return false
	}
	for _, reserved := range []string{
		"test", "localhost", "local", "internal", "invalid", "example",
		"localdomain", "lan", "home.arpa", "example.com", "example.net", "example.org",
	} {
		if host == reserved || strings.HasSuffix(host, "."+reserved) {
			return false
		}
	}
	return host != "" && !strings.HasSuffix(host, ".")
}
