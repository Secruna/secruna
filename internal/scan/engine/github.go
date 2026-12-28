// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

// githubInventory is the inventory of a repository result. Its lists are
// empty, never null.
type githubInventory struct {
	ConfigFiles []githubConfigFile `json:"config_files"`
}

// githubConfigFile is one configuration file of the inventory.
type githubConfigFile struct {
	Client     string   `json:"client"`
	Scope      string   `json:"scope"`
	Path       string   `json:"path"`
	AlsoReadBy []string `json:"also_read_by"`
}

// GitHubPipeline returns the scan stages after discovery for one repository
// of organisation mode (scan-engine §2.10 step 6): the in-memory tree is
// walked with the repository rows of the discovery table, modelled and
// evaluated as a repository unit of a local scan is, in mode github. A file
// is tracked when the tree lists it, followed files are read through the
// unit, and the disk is not touched. Of opts it uses Rules, Feed,
// ExcludePaths, MaxFileBytes and AllowLists. The options that would add to the
// findings and that it cannot honour (the user index, the staged index, the
// client versions of this machine, the changed paths of a pull request) are
// refused with ErrUsage for every repository, so that no result looks as if
// they had been applied. The others describe a local scan and have no meaning
// here: a repository of the API holds no path of this machine, so Home is not
// used. The unit's default workflow permission decides has_write of
// a job without a permissions block; unknown stays Unknown. A walk that a
// limit cut gives the findings of the files it reached and the reason. A
// failed walk or model is an error: the repository has no result, which is
// not a clean one.
func GitHubPipeline(opts Options) github.Pipeline {
	rs := slices.Clone(opts.Rules)
	slices.SortFunc(rs, func(a, b *rules.Rule) int { return strings.Compare(a.ID, b.ID) })

	return func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
		if u.Source == nil {
			return github.RepoResult{}, fmt.Errorf("%w: a unit without a tree", ErrUsage)
		}
		if opts.UserNodes != nil || len(opts.UserUnparsed) > 0 || opts.Staged || opts.DetectVersions || len(opts.ConfigChanged) > 0 {
			return github.RepoResult{}, fmt.Errorf("%w: an option of a local scan in organisation mode", ErrUsage)
		}
		parse.SetMemoryLimit()
		parsers := newPool()
		defer parsers.close()

		patterns, rowOf := repoPatterns()
		w, err := discover.NewWalker(discover.WalkConfig{Patterns: patterns, ExcludePaths: opts.ExcludePaths, MaxFileBytes: opts.MaxFileBytes, Tracked: discover.AllTracked})
		if err != nil {
			return github.RepoResult{}, fmt.Errorf("engine: compile the discovery table: %w", err)
		}
		wr, err := w.WalkSource(ctx, u.Source)
		if err != nil {
			return github.RepoResult{}, fmt.Errorf("engine: walk unit: %w", err)
		}
		res := Result{Complete: true}
		addWalk(&res, u.ID, wr)
		files, err := withDiscoveryRows(wr.Files, rowOf)
		if err != nil {
			return github.RepoResult{}, err
		}
		for i := range files {
			files[i].gha = parse.GHAConfig{DefaultWorkflowPermissions: u.WorkflowPermissions}
		}

		// A path that a truncated tree does not list is not known to be
		// untracked; the unit's own answer (a listed link) comes first.
		tracked := u.Tracked
		if tracked == nil {
			tracked = func(name string) gitindex.Tracked {
				switch fi, err := u.Source.Lstat(name); {
				case err == nil && !fi.IsDir():
					return gitindex.TrackedTrue
				case u.Truncated:
					return gitindex.TrackedUnknown
				}
				return gitindex.TrackedFalse
			}
		}
		read := u.ReadFile
		if read == nil {
			read = u.Source.ReadFile
		}
		ui := parse.UnitInput{ID: u.ID, Kind: "repository", OS: runtime.GOOS, Mode: "github", Environment: environment(), Tracked: tracked}
		ui.CodeownersFile, ui.Codeowners = codeowners(files)
		ru, err := modelUnit(ctx, ui, files, mcpid.Context{}, parse.TrustEnv{}, read, &res, parsers)
		if err != nil {
			return github.RepoResult{}, err
		}

		// The API lists the tree of a commit, so the git state is known.
		ru.Facts, ru.Feed = runFacts(Options{Feed: opts.Feed}), opts.Feed
		ru.Facts.Inputs = append(ru.Facts.Inputs, "git_index")
		if ui.Codeowners != nil {
			ru.Facts.Inputs = append(ru.Facts.Inputs, "codeowners")
		}
		if u.WorkflowPermissions != "" {
			ru.Facts.Flags = append(ru.Facts.Flags, "github_settings")
		}
		if err := runRulesWith(ctx, rs, ru, opts.AllowLists, "repo", &res, map[string]bool{}, parsers); err != nil {
			return github.RepoResult{}, err
		}
		sortResult(&res)

		// The inventory names each configuration file and its client, never content.
		inv := githubInventory{ConfigFiles: make([]githubConfigFile, 0, len(res.ConfigFiles))}
		for _, f := range res.ConfigFiles {
			inv.ConfigFiles = append(inv.ConfigFiles, githubConfigFile{
				Client: f.Client, Scope: f.Scope, Path: f.Path, AlsoReadBy: append([]string{}, f.AlsoReadBy...),
			})
		}
		inventory, err := json.Marshal(inv)
		if err != nil {
			return github.RepoResult{}, fmt.Errorf("engine: encode the inventory: %w", err)
		}

		return github.RepoResult{
			Findings: res.Findings, Inventory: inventory, NotAssessed: res.NotAssessed, Diagnostics: res.Diagnostics,
			IncompleteReason: res.IncompleteReason,
		}, nil
	}
}
