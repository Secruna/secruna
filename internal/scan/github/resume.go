// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The status of a repository in a run and in the state file. Only a done
// repository is not fetched again by a later run; incomplete is one given up
// for the rate limit, failed one whose fetch or scan failed.
const (
	StatusDone       = "done"
	StatusIncomplete = "incomplete"
	StatusFailed     = "failed"

	stateSchema = "secruna.github-state/v1" // the format of the state file
	maxState    = 256 << 20                 // the largest state file that is read back
)

// FlagSet returns the flags of a run that change its result, one "name=value"
// string per flag and per pattern, sorted, with the scanner version; runs
// share a state file only when their sets are equal (Client.FlagSet adds the
// API host). Flags that only change the output (quiet, the state file) are
// left out; the caller puts every other such scan flag into Extra.
func (o Options) FlagSet() []string {
	set := []string{
		"version=" + o.Version,
		"github-org=" + o.Org,
		"github-settings=" + strconv.FormatBool(o.Settings),
		"include-archived=" + strconv.FormatBool(o.Filter.IncludeArchived),
		"include-forks=" + strconv.FormatBool(o.Filter.IncludeForks),
		"max-repos=" + strconv.Itoa(o.Filter.MaxRepos),
	}
	for prefix, values := range map[string][]string{"include=": o.Filter.Include, "exclude=": o.Filter.Exclude, "extra:": o.Extra} {
		for _, v := range values {
			set = append(set, prefix+v) // sorted below, so the map order does not show
		}
	}
	slices.Sort(set)
	return set
}

// FlagSet returns the flag set of a run of o with this client: that of o
// and the API the client reads, so that an organisation of the same name on
// another host has another state file.
func (c *Client) FlagSet(o Options) []string {
	set := o.FlagSet()
	set = append(set, "github-api-url="+c.rest)
	slices.Sort(set)
	return set
}

// ResumePath returns the default state file of a run below home, Secruna's
// own directory: state/github/<org>-<first 12 hex digits of the SHA-256 of
// the sorted flag set>.json. An org that cannot be a file name is refused.
func ResumePath(home, org string, flags []string) (string, error) {
	if !name(org) || strings.ContainsAny(org, `\`) {
		return "", ErrName
	}
	// Each flag is written with its length, so that no two sets hash alike.
	h := sha256.New()
	for _, f := range slices.Sorted(slices.Values(flags)) {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(f), f)
	}
	return filepath.Join(home, "state", "github", org+"-"+hex.EncodeToString(h.Sum(nil))[:12]+".json"), nil
}

// repoState is the record of one repository in the state file: the SHA of
// the tree of its default branch, the status, and the result (never content).
type repoState struct {
	SHA    string      `json:"sha"`
	Status string      `json:"status"`
	Result *RepoResult `json:"result,omitempty"`
}

// state is the content of the state file.
type state struct {
	Schema string               `json:"schema"`
	Flags  []string             `json:"flags"`
	Repos  map[string]repoState `json:"repos"` // by owner/name
}

// loadState reads the state file of a run with the given flag set. A file
// that is missing, too large, unparsable, of another format or written by a
// run with other flags gives an empty state: every repository is fetched.
func loadState(file string, flags []string) state {
	fresh := state{Schema: stateSchema, Flags: flags, Repos: map[string]repoState{}}
	if file == "" {
		return fresh
	}
	f, err := os.Open(filepath.Clean(file))
	if err != nil {
		return fresh
	}
	defer func() { _ = f.Close() }()

	var s state
	data, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(data) > maxState || json.Unmarshal(data, &s) != nil ||
		s.Schema != stateSchema || !slices.Equal(s.Flags, flags) || s.Repos == nil {
		return fresh
	}
	return s
}

// save writes the state file (mode 0600, its directories 0700) beside its
// place and renames it: an interruption leaves the old state or the new one.
func (s state) save(file string) error {
	s.Schema = stateSchema
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("github: encode the state file: %w", err)
	}
	dir, base := filepath.Split(filepath.Clean(file))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("github: create the state directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("github: open the state directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	tmp := base + ".tmp"
	if err := root.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("github: write the state file: %w", err)
	}
	if err := root.Rename(tmp, base); err != nil {
		_ = root.Remove(tmp)
		return fmt.Errorf("github: replace the state file: %w", err)
	}
	return nil
}

// done returns the recorded result of a repository when it need not be
// fetched again: done, with a result, at the SHA its default branch has now.
func (s state) done(repo, sha string) (*RepoResult, bool) {
	r, ok := s.Repos[repo]
	if !ok || r.Status != StatusDone || r.Result == nil || sha == "" || r.SHA != sha {
		return nil, false
	}
	return r.Result, true
}
