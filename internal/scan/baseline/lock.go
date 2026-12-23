// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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
// missing keys (matched exactly, case included), a key given twice in one
// object, a wrong schema or version, a value that breaks a pattern of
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

// lockShape is the key set of one object level of lock-v1.schema.json:
// keys nil allows any key (tools by name); nested gives the shape of the
// object, or of each object of the array, under a key; nullable names the
// keys whose value may be null.
type lockShape struct {
	keys, required, nullable []string
	nested                   map[string]*lockShape
}

// maxLockDepth bounds the nesting the key walker follows; a valid lock has
// five levels (file, servers, server, surface, tools).
const maxLockDepth = 8

// lockShapes returns the shape of the file from the JSON tags of the types
// the typed decoder fills, so that both readers know the same keys.
func lockShapes() *lockShape {
	tags := func(v any) []string {
		t := reflect.TypeOf(v)
		keys := make([]string, 0, t.NumField())
		for i := range t.NumField() {
			k, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			keys = append(keys, k)
		}
		return keys
	}
	surface := &lockShape{keys: tags(rules.LockSurface{}), required: surfaceKeys, nested: map[string]*lockShape{"tools": {}}}
	server := &lockShape{keys: tags(rules.LockServer{}), required: serverKeys, nullable: []string{"pinned"}, nested: map[string]*lockShape{"surface": surface}}
	return &lockShape{keys: tags(lockFile{}), required: []string{"schema", "lock_version", "servers"}, nested: map[string]*lockShape{"servers": server}}
}

// requireKeys checks the keys of the file, its servers and their surfaces as
// the schema does, which the typed decoder cannot: encoding/json matches a
// key to a member ignoring case and keeps the last of two equal keys, and it
// cannot tell a missing key or a null from a zero value. Every object key
// must be known exactly, given once, and every required key present; null is
// a value only of the keys the schema allows it for (pinned).
func requireKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	return walkLock(dec, lockShapes(), false, 0)
}

// walkLock reads one value from dec. A value under a shape must be an
// object, or an array of objects, of that shape; null only when nullOK.
func walkLock(dec *json.Decoder, sh *lockShape, nullOK bool, depth int) error {
	if depth > maxLockDepth {
		return lockErr("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return lockErr("not a JSON object")
	}
	delim, ok := tok.(json.Delim)
	switch {
	case tok == nil && !nullOK:
		return lockErr("a value is null")
	case !ok && sh != nil:
		return lockErr("a server or surface is not an object")
	case !ok:
		return nil
	case delim == '[':
		for dec.More() {
			if err := walkLock(dec, sh, false, depth+1); err != nil {
				return err
			}
		}
	default: // '{'
		seen := map[string]bool{}
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return lockErr("not a JSON object")
			}
			k, _ := t.(string)
			switch {
			case seen[k]:
				return lockErr("a key is given twice")
			case sh != nil && sh.keys != nil && !slices.Contains(sh.keys, k):
				return lockErr("unknown key")
			}
			seen[k] = true
			var next *lockShape
			nullable := false
			if sh != nil {
				next, nullable = sh.nested[k], slices.Contains(sh.nullable, k)
			}
			if err := walkLock(dec, next, nullable, depth+1); err != nil {
				return err
			}
		}
		if sh != nil {
			for _, r := range sh.required {
				if !seen[r] {
					return lockErr("required key %s missing", r)
				}
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return lockErr("not a JSON object")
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
