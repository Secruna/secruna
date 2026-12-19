// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/rules"
)

// LockFile is the name of the pin file at the unit root (scan-engine §8.7).
const LockFile = "secruna.lock"

// MaxLockBytes is the largest pin file that is read.
const MaxLockBytes = 4 << 20

const (
	lockSchema  = "secruna.lock/v1"
	lockVersion = 1
	exitFail    = 1
	exitUsage   = 2
)

// ErrLock is the configuration-class error of a pin file that cannot be
// used (exit 2). Its text names the problem, never the file's content.
var ErrLock = errors.New("baseline: invalid secruna.lock")

// lockFile is secruna.lock/v1 with its members in key order.
type lockFile struct {
	GeneratedBy string             `json:"generated_by,omitempty"`
	LockVersion int                `json:"lock_version"`
	Schema      string             `json:"schema"`
	Servers     []rules.LockServer `json:"servers"`
}

// Compile only when a lock is used, avoiding work on the hook startup path.
var lockPatterns = sync.OnceValues(func() (map[string]*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable patterns, compiled once on demand
	return map[string]*regexp.Regexp{
		"launch":    regexp.MustCompile(`^sl1:[0-9a-hjkmnp-tv-z]{26}$`),
		"surface":   regexp.MustCompile(`^ss1:[0-9a-f]{64}$`),
		"tool":      regexp.MustCompile(`^st1:[0-9a-f]{64}$`),
		"date":      regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`),
		"digest":    regexp.MustCompile(`^(sha256|sha512):[0-9a-f]{64,128}$|^sha512-[A-Za-z0-9+/=]{86,88}$`),
		"generated": regexp.MustCompile(`^secruna [0-9]+\.[0-9]+\.[0-9]+`),
	}, nil
})

//nolint:gochecknoglobals // immutable enums and required keys of lock-v1.schema.json
var (
	lockClients  = []string{"claude-code", "cursor", "codex", "copilot", "vscode", "claude-desktop", "gemini-cli", "windsurf", "generic"}
	lockScopes   = []string{"project", "local", "user", "managed"}
	lockTranspor = []string{"stdio", "http", "sse", "ws"}
	serverKeys   = []string{"name", "client", "scope", "config_path", "transport", "launch_id", "pinned"}
	surfaceKeys  = []string{"surface_hash", "observed_at", "protocol_version", "tools"}
)

func lockErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrLock, fmt.Sprintf(format, a...))
}

// ReadLock decodes a pin file as a configuration-class reader: unknown or
// missing keys, a wrong schema or version, a value that breaks a pattern of
// lock-v1.schema.json, a server given twice and trailing data are ErrLock,
// never an empty lock. SurfaceChecked of the result is false.
func ReadLock(data []byte) (rules.Lock, error) {
	if len(data) > MaxLockBytes {
		return rules.Lock{}, lockErr("larger than %d bytes", MaxLockBytes)
	}
	var f lockFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return rules.Lock{}, lockErr("not a secruna.lock/v1 JSON object with known keys")
	}
	if _, err := dec.Token(); err == nil {
		return rules.Lock{}, lockErr("data after the JSON object")
	}
	if err := requireKeys(data); err != nil {
		return rules.Lock{}, err
	}
	patterns, _ := lockPatterns()
	switch {
	case f.Schema != lockSchema:
		return rules.Lock{}, lockErr("schema is not %s", lockSchema)
	case f.LockVersion != lockVersion:
		return rules.Lock{}, lockErr("lock_version is not %d", lockVersion)
	case f.GeneratedBy != "" && !patterns["generated"].MatchString(f.GeneratedBy):
		return rules.Lock{}, lockErr("generated_by is malformed")
	}
	seen := map[[3]string]bool{}
	for i, s := range f.Servers {
		if err := checkServer(s); err != nil {
			return rules.Lock{}, fmt.Errorf("%w (server %d)", err, i+1)
		}
		k := [3]string{s.Client, s.Scope, s.Name}
		if seen[k] {
			return rules.Lock{}, lockErr("server %d is given twice", i+1)
		}
		seen[k] = true
	}
	return rules.Lock{Servers: f.Servers}, nil
}

// requireKeys checks the required keys of the file, its servers and their
// surfaces, which the typed decoder cannot tell from zero values.
func requireKeys(data []byte) error {
	var raw struct {
		Schema      json.RawMessage `json:"schema"`
		LockVersion json.RawMessage `json:"lock_version"`
		Servers     []map[string]json.RawMessage
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.Schema == nil || raw.LockVersion == nil || raw.Servers == nil {
		return lockErr("schema, lock_version or servers missing")
	}
	for i, s := range raw.Servers {
		for _, k := range serverKeys {
			if _, ok := s[k]; !ok {
				return lockErr("server %d has no %s", i+1, k)
			}
		}
		if surf, ok := s["surface"]; ok {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(surf, &m); err != nil {
				return lockErr("server %d: surface is not an object", i+1)
			}
			for _, k := range surfaceKeys {
				if _, ok := m[k]; !ok {
					return lockErr("server %d: surface has no %s", i+1, k)
				}
			}
		}
	}
	return nil
}

func checkServer(s rules.LockServer) error {
	patterns, _ := lockPatterns()
	switch {
	case s.Name == "" || s.ConfigPath == "":
		return lockErr("name or config_path empty")
	case !slices.Contains(lockClients, s.Client), !slices.Contains(lockScopes, s.Scope), !slices.Contains(lockTranspor, s.Transport):
		return lockErr("client, scope or transport unknown")
	case !patterns["launch"].MatchString(s.LaunchID):
		return lockErr("launch_id is malformed")
	case s.ArtifactDigest != "" && !patterns["digest"].MatchString(s.ArtifactDigest):
		return lockErr("artifact_digest is malformed")
	case utf8.RuneCountInString(s.Note) > 300: // maxLength counts characters, not bytes
		return lockErr("note longer than 300 characters")
	case s.Surface == nil:
		return nil
	case !patterns["surface"].MatchString(s.Surface.SurfaceHash), !patterns["date"].MatchString(s.Surface.ObservedAt), !patterns["date"].MatchString(s.Surface.ProtocolVersion):
		return lockErr("surface_hash, observed_at or protocol_version is malformed")
	}
	for name, h := range s.Surface.Tools {
		if name == "" || len(name) > 128 || !patterns["tool"].MatchString(h) {
			return lockErr("a tool name or tool hash is malformed")
		}
	}
	return nil
}

// WriteLock returns the pin file for the current servers (--write-lock):
// project and local scope only, sorted by client, scope and name, two-space
// indentation, keys sorted. A current server without a surface keeps the
// surface of its previous entry when the launch_id is unchanged; so do the
// hand-added note and artifact_digest. previous may be nil.
func WriteLock(current []rules.LockServer, previous *rules.Lock, generatedBy string) ([]byte, error) {
	prev := map[[3]string]rules.LockServer{}
	if previous != nil {
		for _, p := range previous.Servers {
			prev[[3]string{p.Client, p.Scope, p.Name}] = p
		}
	}
	f := lockFile{GeneratedBy: generatedBy, LockVersion: lockVersion, Schema: lockSchema, Servers: []rules.LockServer{}}
	for _, c := range current {
		if !rules.Pinnable(c.Scope) {
			continue
		}
		if p, ok := prev[[3]string{c.Client, c.Scope, c.Name}]; ok && p.LaunchID == c.LaunchID {
			if c.Surface == nil {
				c.Surface = p.Surface
			}
			c.Note = cmp.Or(c.Note, p.Note)
			c.ArtifactDigest = cmp.Or(c.ArtifactDigest, p.ArtifactDigest)
		}
		if err := checkServer(c); err != nil {
			return nil, fmt.Errorf("server %s: %w", c.Name, err)
		}
		f.Servers = append(f.Servers, c)
	}
	slices.SortFunc(f.Servers, func(a, b rules.LockServer) int {
		return cmp.Or(strings.Compare(a.Client, b.Client), strings.Compare(a.Scope, b.Scope), strings.Compare(a.Name, b.Name))
	})
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("baseline: encode secruna.lock: %w", err)
	}
	return buf.Bytes(), nil
}

// LockResult is the outcome of --verify-lock for one unit: the drifts, and
// whether the tool descriptions were compared (lock.surface_checked).
type LockResult struct {
	Drifts         []rules.LockDrift
	SurfaceChecked bool
}

// VerifyLock compares the lock with the current servers (rules.CompareLock).
func VerifyLock(lock rules.Lock, current []rules.LockServer) LockResult {
	return LockResult{Drifts: rules.CompareLock(lock, current), SurfaceChecked: lock.SurfaceChecked}
}

// Failed reports whether a drift fails the verification.
func (r LockResult) Failed() bool { return slices.ContainsFunc(r.Drifts, rules.LockDrift.Fails) }

// Exit returns the exit code of the scan given the code its findings gave:
// at least 1 when the verification failed, whatever --fail-on is; a usage
// error (2) stays.
func (r LockResult) Exit(code int) int {
	if r.Failed() {
		return max(code, exitFail)
	}
	return code
}

// LockErrorExit is the exit code of an error from ReadLock: 2 for a pin
// file that cannot be used (configuration class), 0 for none.
func LockErrorExit(err error) int {
	if err != nil {
		return exitUsage
	}
	return 0
}
