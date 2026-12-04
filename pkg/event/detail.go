// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"fmt"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// Level is a detail level of guard-runtime §8.4.
type Level string

// The detail levels. Full applies to the member local only and is never uploaded (NFR-3.8).
const (
	Minimal  Level = "minimal"
	Standard Level = "standard"
	Full     Level = "full"
)

func rank(l Level) int {
	switch l {
	case Minimal:
		return 1
	case Standard:
		return 2
	case Full:
		return 3
	}

	return 0
}

// Split applies the level rule of §8.4. logDetail is the configured log.detail ("" is the
// default, standard); maxUpload is settings.max_upload_detail of the membership document ("" is
// no cap). hashed, the level of the hashed and uploadable part, is
// min(logDetail, standard, maxUpload); local is logDetail when it is above hashed, and ""
// otherwise. An unknown level, or a cap other than minimal or standard, gives ErrInvalid.
func Split(logDetail, maxUpload Level) (hashed, local Level, err error) {
	if logDetail == "" {
		logDetail = Standard
	}

	if maxUpload == "" {
		maxUpload = Standard
	}

	if rank(logDetail) == 0 || rank(maxUpload) == 0 || maxUpload == Full {
		return "", "", fmt.Errorf("%w: unknown detail level", ErrInvalid)
	}

	hashed = Standard
	if logDetail == Minimal || maxUpload == Minimal {
		hashed = Minimal
	}

	if rank(logDetail) > rank(hashed) {
		local = logDetail
	}

	return hashed, local, nil
}

// describe writes the members of the call c into rec, redacted (R2), each group where the levels
// put it (§8.4 table): the hashed part at the level rec.Detail, the rest under local with
// local.level. input selects the description of the tool input (shell, mcp, secrets, summary,
// paths, hosts, arguments), which a decision record carries and an outcome record does not.
func (e Envelope) describe(rec *Record, local Level, c Call, input bool) {
	set := e.redactor()
	hashedStandard := rec.Detail == string(Standard)
	atLeastStandard := hashedStandard || local != ""

	rec.Client, rec.ClientVersion, rec.NativeEvent, rec.NativeTool = c.Client, c.ClientVersion, c.NativeEvent, c.NativeTool
	rec.ToolUseID, rec.Kind, rec.SessionID, rec.SessionMode = c.ToolUseID, c.Kind, c.SessionID, c.SessionMode
	rec.SessionModeSource, rec.ClientPermission = c.SessionModeSource, c.ClientPermissionMode

	// l collects the standard-level members; they move to the hashed part when it is standard.
	var l schema.EventLocal
	if atLeastStandard {
		l.CWD, l.RepoRoot, l.Branch = limit(set, c.CWD, maxPath), limit(set, c.RepoRoot, maxPath), limit(set, c.RepoBranch, 256)
	}

	if input {
		rec.Secrets = make([]schema.Secret, 0, min(len(c.Secrets), 64))
		for _, s := range c.Secrets[:min(len(c.Secrets), 64)] {
			rec.Secrets = append(rec.Secrets, schema.Secret{Pattern: s.Pattern, Where: limit(set, s.Where, 256)})
		}

		if c.Shell != nil {
			rec.Shell = &schema.EventShell{
				Class: c.Shell.Class, Tags: c.Shell.Tags, Dialect: c.Shell.Dialect,
				Program: limit(set, c.Shell.Program, 256), Subcommand: limit(set, c.Shell.Subcommand, 256),
			}
			if c.Shell.Programs != nil {
				rec.Shell.Programs = limitAll(set, c.Shell.Programs, 32, 256)
			}
		}

		if c.MCP != nil {
			rec.MCP = &schema.EventMCP{
				Server: c.MCP.Server, ServerIdentity: c.MCP.ServerIdentity, IdentityMismatch: c.MCP.IdentityMismatch,
				Tool: c.MCP.Tool,
			}
		}
	}

	if input && atLeastStandard {
		var cut bool
		if l.Summary, cut = Summary(set, c.Summary); cut {
			l.SummaryTruncated = &cut
		}

		l.Paths, l.Hosts = limitAll(set, c.Paths, 64, maxPath), limitAll(set, c.Hosts, 32, 253)
		if n := c.PathsUnresolved; n > 0 {
			l.PathsUnresolved = &n
		}

		if c.MCP != nil && c.MCP.ArgKeys != nil {
			l.ArgKeys = limitAll(set, c.MCP.ArgKeys, 128, 128)
		}
	}

	remote := limit(set, c.RepoRemote, 512)
	keep := local != ""

	if hashedStandard {
		rec.CWD, rec.Summary, rec.SummaryTruncated = l.CWD, l.Summary, l.SummaryTruncated
		rec.Paths, rec.PathsUnresolved, rec.Hosts = l.Paths, l.PathsUnresolved, l.Hosts

		if rec.MCP != nil {
			rec.MCP.ArgKeys = l.ArgKeys
		}

		if remote != "" || l.RepoRoot != "" || l.Branch != "" {
			rec.Repo = &schema.Repo{Remote: remote, Root: l.RepoRoot, Branch: l.Branch}
		}

		l, keep = schema.EventLocal{}, false
	} else if remote != "" {
		rec.Repo = &schema.Repo{Remote: remote}
	}

	if input && local == Full && c.Args != "" {
		args, cut := Args(set, c.Args)
		l.ArgsRedacted, l.ArgsTruncated, keep = args, &cut, true
	}

	if abs := c.PathsAbs; abs != nil && atLeastStandard {
		l.PathsAbs = &schema.PathsAbs{CWD: limit(set, abs.CWD, maxPath), RepoRoot: limit(set, abs.RepoRoot, maxPath)}
		if abs.Paths != nil {
			l.PathsAbs.Paths = limitAll(set, abs.Paths, 64, maxPath)
		}

		keep = true
	}

	if keep {
		l.Level = string(local)
		rec.Local = &l
	}
}

// redactor returns the pattern set of the envelope, or the built-in set.
func (e Envelope) redactor() *secrets.Set {
	if e.Secrets != nil {
		return e.Secrets
	}

	return secrets.Default()
}
