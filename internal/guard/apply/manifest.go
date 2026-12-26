// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
)

const (
	// ManifestSchema is the schema member of applied.json.
	ManifestSchema = "secruna.applied/v1"
	timeLayout     = "2006-01-02T15:04:05.000Z"
	// verificationNote is recorded when the caller of Apply supplies no verification.
	verificationNote = "verification pending: the guard doctor round trip is not available in this build"
)

// Manifest is secruna.applied/v1 (guard-runtime §11.2) in the member order of the design example.
type Manifest struct {
	Schema         string    `json:"schema"`
	Revision       int       `json:"revision"`
	UpdatedAt      string    `json:"updated_at"`
	SecrunaVersion string    `json:"secruna_version"`
	Binary         Binary    `json:"binary"`
	StateHome      string    `json:"state_home,omitempty"`
	Installs       []Install `json:"installs"`
}

// Binary is the manifest's binary member.
type Binary struct {
	Path           string `json:"path"`
	ResolvedPath   string `json:"resolved_path,omitempty"`
	SHA256         string `json:"sha256"`
	InstallChannel string `json:"install_channel,omitempty"`
}

// Install is one installs[] entry.
type Install struct {
	InstallID     string       `json:"install_id"`
	Client        string       `json:"client"`
	Surface       string       `json:"surface,omitempty"`
	Scope         string       `json:"scope"`
	ProjectRoot   string       `json:"project_root,omitempty"`
	ClientVersion string       `json:"client_version,omitempty"`
	AppliedAt     string       `json:"applied_at"`
	PolicyHash    string       `json:"policy_hash"`
	Mode          string       `json:"mode"`
	FailClosed    bool         `json:"fail_closed"`
	TimeoutS      int          `json:"registration_timeout_s"`
	Events        []string     `json:"events,omitempty"`
	Files         []File       `json:"files"`
	Verification  Verification `json:"verification"`
	Native        []Native     `json:"native,omitempty"`
}

// File is one files[] entry of an install.
type File struct {
	Path           string   `json:"path"`
	Format         string   `json:"format"`
	Strategy       string   `json:"strategy"`
	Created        bool     `json:"created"`
	CreatedDirs    []string `json:"created_dirs,omitempty"`
	OriginalSHA256 string   `json:"original_sha256,omitempty"`
	OriginalSize   *int64   `json:"original_size,omitempty"`
	OriginalMode   string   `json:"original_mode,omitempty"`
	BackupPath     string   `json:"backup_path,omitempty"`
	WrittenSHA256  string   `json:"written_sha256"`
	WrittenSize    int64    `json:"written_size"`
	WrittenMtimeNS int64    `json:"written_mtime_ns,omitempty"`
	Owned          []Owned  `json:"owned"`
}

// Verification is the post-apply verification of an install (§11.1 step 10).
type Verification struct {
	Status    string   `json:"status"`
	CheckedAt string   `json:"checked_at"`
	Notes     []string `json:"notes"`
}

// Native is one native[] record of an install.
type Native struct {
	Mapping string `json:"mapping"`
	RuleID  string `json:"rule_id,omitempty"`
	File    string `json:"file"`
	Pointer string `json:"pointer"`
}

// known reports whether the status is one of the schema's.
func (v Verification) known() bool {
	switch v.Status {
	case "ok", "managed_precedence_discards", "managed_hooks_only_blocks", "trust_pending", "round_trip_failed", "not_verifiable":
		return true
	}
	return false
}

// verify is §11.1 step 10: with the manifest written in place, it records what opt.Verify finds for each plan at the
// same revision. It returns the manifest on disk and the output lines: a warning for every install that is not ok. A
// failure here undoes nothing; when the result cannot be recorded, written stays, which says not_verifiable.
func (m *Manifest) verify(ctx context.Context, opt Options, path string, plans []InstallPlan, written []byte) ([]byte, string) {
	if opt.Verify == nil {
		return written, "warning: " + verificationNote + "\n"
	}
	var out strings.Builder
	for _, p := range plans {
		v := opt.Verify(ctx, p)
		if !v.known() {
			v = Verification{Status: "not_verifiable", Notes: []string{"the verification returned no known status; run secruna guard doctor"}}
		}
		v.CheckedAt, v.Notes = opt.Now().UTC().Format(timeLayout), append([]string{}, v.Notes...)
		m.find(p).Verification = v
		if v.Status == "ok" {
			fmt.Fprintf(&out, "Verified: %s\n", p.Client)
			continue
		}
		fmt.Fprintf(&out, "warning: %s: verification %s: %s\n", p.Client, v.Status, strings.Join(v.Notes, "; "))
	}
	data, err := m.encode()
	if err == nil {
		err = writeManifest(path, data, opt.fault)
	}
	if err != nil {
		return written, out.String() + "warning: the verification could not be recorded in the manifest; run secruna guard doctor\n"
	}
	return data, out.String()
}

// loadManifest reads applied.json; absent is empty, unreadable or unparsable refuses (fail closed).
func loadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the designed manifest path.
	if errors.Is(err, fs.ErrNotExist) {
		return &Manifest{Schema: ManifestSchema}, nil
	}
	var m Manifest
	if err == nil && len(data) > maxFileSize {
		err = errors.New("too large")
	} else if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err == nil && (m.Schema != ManifestSchema || m.Revision < 1) {
		err = errors.New("not a secruna.applied/v1 manifest")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: state/applied.json cannot be read: %w", ErrRefused, err)
	}
	return &m, nil
}

// find returns the install of the same client, scope and project root.
func (m *Manifest) find(p InstallPlan) *Install {
	if i := slices.IndexFunc(m.Installs, func(in Install) bool {
		return in.Client == p.Client && in.Scope == p.Scope && in.ProjectRoot == p.ProjectRoot
	}); i >= 0 {
		return &m.Installs[i]
	}
	return nil
}

// file returns the files[] record of path.
func (in *Install) file(path string) *File {
	if i := slices.IndexFunc(in.Files, func(f File) bool { return f.Path == path }); i >= 0 {
		return &in.Files[i]
	}
	return nil
}

// buildManifest merges this run's installs into the prior manifest with revision + 1 (§11.1 step 9). An unwritten
// file keeps its prior record; a rewritten one keeps its first original and backup, so remove restores pre-Guard bytes.
func buildManifest(opt Options, plans []InstallPlan, ops []*op, ids []string, prior *Manifest) *Manifest {
	now := opt.Now().UTC().Format(timeLayout)
	m := *prior
	m.Installs = append([]Install(nil), prior.Installs...)
	m.Schema, m.Revision, m.UpdatedAt = ManifestSchema, prior.Revision+1, now
	m.SecrunaVersion, m.Binary, m.StateHome = opt.Version, opt.Binary, opt.StateHome
	for i, p := range plans {
		in := Install{
			InstallID: ids[i], Client: p.Client, Surface: p.Surface, Scope: p.Scope, ProjectRoot: p.ProjectRoot,
			ClientVersion: p.ClientVersion, AppliedAt: now, PolicyHash: p.PolicyHash, Mode: p.Mode,
			FailClosed: p.FailClosed, TimeoutS: p.TimeoutS, Events: p.Events, Native: p.Native,
			Verification: Verification{Status: "not_verifiable", CheckedAt: now, Notes: []string{verificationNote}},
		}
		written := false
		for _, o := range ops {
			if o.inst == i {
				written = written || o.renamed
				in.Files = append(in.Files, o.fileRecord())
			}
		}
		old := m.find(p)
		if old == nil {
			m.Installs = append(m.Installs, in)
			continue
		}
		if !written {
			in.AppliedAt = old.AppliedAt
		}
		*old = in
	}
	return &m
}

// fileRecord is the files[] record of one op after the write. A file left as it was keeps its prior record with
// what it now holds as written and owned (§11.1: "the manifest entry is refreshed only").
func (o *op) fileRecord() File {
	if !o.renamed && o.prior != nil {
		f := *o.prior
		f.Path, f.WrittenSHA256, f.WrittenSize, f.WrittenMtimeNS = o.target, "sha256:"+sha256Hex(o.orig), int64(len(o.orig)), o.mtime.UnixNano()
		f.Owned = []Owned{}
		for _, ow := range o.merged.Owned {
			ow.ValueSHA256 = "sha256:" + ow.ValueSHA256
			f.Owned = append(f.Owned, ow)
		}
		return f
	}
	size := int64(len(o.orig))
	f := File{
		Path: o.target, Format: o.plan.Format, Strategy: o.plan.Strategy, Created: !o.exists, CreatedDirs: o.dirs,
		WrittenSHA256: "sha256:" + sha256Hex(o.next), WrittenSize: int64(len(o.next)), Owned: []Owned{},
	}
	for _, ow := range o.merged.Owned {
		ow.ValueSHA256 = "sha256:" + ow.ValueSHA256
		f.Owned = append(f.Owned, ow)
	}
	if o.exists {
		f.OriginalSHA256, f.OriginalSize, f.OriginalMode, f.BackupPath = "sha256:"+sha256Hex(o.orig), &size, fmt.Sprintf("%04o", o.mode), o.backup
	}
	if o.prior != nil {
		f.Created, f.CreatedDirs = o.prior.Created, o.prior.CreatedDirs
		f.OriginalSHA256, f.OriginalSize, f.OriginalMode, f.BackupPath = o.prior.OriginalSHA256, o.prior.OriginalSize, o.prior.OriginalMode, o.prior.BackupPath
	}
	if info, err := os.Stat(o.target); err == nil {
		f.WrittenMtimeNS = info.ModTime().UnixNano()
	}
	return f
}

// encode is the manifest as written: indented JSON with a final line break.
func (m *Manifest) encode() ([]byte, error) {
	data, err := json.MarshalIndent(m, "", "  ")
	return append(data, '\n'), err
}
