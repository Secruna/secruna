// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// MaxBytes caps the managed configuration that is read (SEC-4).
const MaxBytes = 64 << 10

// The file sources of the managed configuration.
const (
	linuxPath     = "/etc/secruna/managed.json"
	darwinPath    = "/Library/Application Support/Secruna/managed.json"
	darwinProfile = "/Library/Managed Preferences/com.secruna.cli.plist"
)

// State is the outcome of reading the managed configuration.
type State string

// The states of Load. Only StateTrusted carries a configuration.
const (
	StateAbsent    State = "absent"
	StateTrusted   State = "trusted"
	StateUntrusted State = "untrusted" // reported by guard doctor as managed_config_untrusted
	StateInvalid   State = "invalid"   // reported by guard doctor as managed_config_invalid
)

// Config is the managed configuration that IT deploys.
type Config struct {
	ControlURL     string   `json:"control_url"`
	EnrolmentToken string   `json:"enrolment_token"`
	DeviceLabel    string   `json:"device_label,omitempty"`
	AssertedUser   string   `json:"asserted_user,omitempty"`
	GuardClients   []string `json:"guard_clients,omitempty"`
	LockSettings   bool     `json:"lock_settings,omitempty"`
	AllowLogout    *bool    `json:"allow_logout,omitempty"`
}

// LogoutAllowed is allow_logout; absent allows logout.
func (c Config) LogoutAllowed() bool { return c.AllowLogout == nil || *c.AllowLogout }

// Label renders the device_label template ({hostname}, {user}; default {hostname}) into a device label: characters
// outside [A-Za-z0-9 ._-] become '-', at most 64 characters, "managed-device" when nothing remains.
func (c Config) Label(host, user string) string {
	template := c.DeviceLabel
	if template == "" {
		template = "{hostname}"
	}
	label := strings.Map(func(r rune) rune {
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._-", r)) {
			return r
		}
		return '-'
	}, strings.NewReplacer("{hostname}", host, "{user}", user).Replace(template))
	label = strings.TrimSpace(label[:min(len(label), 64)])
	if label == "" {
		return "managed-device"
	}
	return label
}

// Result is the state of the managed configuration, the source it was read from and, when trusted, its content.
// Reason says why a source is not trusted or not valid; it never carries content of the source.
type Result struct {
	State  State
	Source string
	Reason string
	Config Config
}

// Info is the owner and mode (with type bits) of one path, as Lstat returns them.
type Info struct {
	UID  int
	Mode fs.FileMode
}

// FS is the file system the file sources are read from; nil in Options is the operating system's.
type FS interface {
	// Lstat describes name without following a final symbolic link; fs.ErrNotExist when it does not exist.
	Lstat(name string) (Info, error)
	// Open reads at most limit+1 bytes of name without following a final symbolic link and describes the file it
	// opened.
	Open(name string, limit int64) ([]byte, Info, error)
}

// Registry reads the Windows policy key HKLM\SOFTWARE\Policies\Secruna\CLI: its values (strings; a DWORD as its
// decimal form; a multi-string joined with commas) and the SDDL of the key and of each parent key up to
// SOFTWARE\Policies, nearest first. A missing key is fs.ErrNotExist.
type Registry interface {
	Read(ctx context.Context) (map[string]string, []string, error)
}

// Options selects the platform and its sources; nil sources are the operating system's.
type Options struct {
	GOOS     string
	FS       FS
	Registry Registry
}

// Load reads the managed configuration of the platform. A source that exists but is not owned by root (SYSTEM or
// Administrators on Windows) together with every parent, or that someone else may write, or that cannot be examined,
// is untrusted and its content is not returned; a trusted source that does not parse or validate is invalid.
func Load(ctx context.Context, o Options) Result {
	if ctx.Err() != nil {
		return Result{State: StateUntrusted, Reason: "not assessed"}
	}
	switch o.GOOS {
	case "windows":
		if o.Registry == nil {
			o.Registry = systemRegistry()
		}
		return loadRegistry(ctx, o.Registry)
	case "darwin":
		if o.FS == nil {
			o.FS = systemFS()
		}
		r := load(ctx, darwinPath, o.FS)
		if r.State == StateAbsent && o.FS != nil {
			if _, err := o.FS.Lstat(darwinProfile); !errors.Is(err, fs.ErrNotExist) {
				return Result{State: StateInvalid, Source: darwinProfile, Reason: "configuration profiles are not read; deploy " + darwinPath}
			}
		}
		return r
	default:
		if o.FS == nil {
			o.FS = systemFS()
		}
		return load(ctx, linuxPath, o.FS)
	}
}

// parents returns the directories above path up to the root, nearest first.
func parents(path string) []string {
	var out []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		out = append(out, dir)
		if dir == filepath.Dir(dir) {
			return out
		}
	}
}

// rootOnly reports whether info is root's, not a link, and writable by nobody else.
func rootOnly(info Info) bool {
	return info.UID == 0 && info.Mode&fs.ModeSymlink == 0 && info.Mode.Perm()&0o022 == 0
}

func load(ctx context.Context, path string, fsys FS) Result {
	untrusted := func(reason string) Result { return Result{State: StateUntrusted, Source: path, Reason: reason} }
	if fsys == nil {
		return untrusted("no file system on this platform")
	}
	info, err := fsys.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Result{State: StateAbsent, Source: path}
	}
	if err != nil || !info.Mode.IsRegular() || !rootOnly(info) {
		return untrusted("the file is not owned by root or is writable by another user")
	}
	for _, dir := range parents(path) {
		if d, err := fsys.Lstat(dir); err != nil || !d.Mode.IsDir() || !rootOnly(d) {
			return untrusted("a parent directory is not owned by root or is writable by another user")
		}
	}
	data, opened, err := fsys.Open(path, MaxBytes)
	if err != nil || !opened.Mode.IsRegular() || !rootOnly(opened) {
		return untrusted("the file changed while it was read")
	}
	if ctx.Err() != nil {
		return untrusted("not assessed")
	}
	return parse(path, data)
}

func parse(source string, data []byte) Result {
	invalid := Result{State: StateInvalid, Source: source, Reason: "not valid JSON of the managed configuration keys"}
	if len(data) > MaxBytes {
		invalid.Reason = "larger than 64 KiB"
		return invalid
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return invalid
	}
	return validated(source, c)
}

// validated checks the values: control_url an HTTPS origin, enrolment_token an organisation enrolment token,
// printable text, known clients.
func validated(source string, c Config) Result {
	c.ControlURL = strings.TrimSuffix(c.ControlURL, "/")
	u, err := url.Parse(c.ControlURL)
	ok := err == nil && len(c.ControlURL) <= 2048 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		strings.IndexFunc(u.Host, func(r rune) bool { return r <= ' ' || r > 126 }) < 0 &&
		regexp.MustCompile(`^sce_[0-9A-HJKMNP-TV-Z]{40}$`).MatchString(c.EnrolmentToken) && printable(c.DeviceLabel, 256) && printable(c.AssertedUser, 254) && len(c.GuardClients) <= 3
	for _, client := range c.GuardClients {
		ok = ok && slices.Contains([]string{"claude-code", "cursor", "codex"}, client)
	}
	if !ok {
		return Result{State: StateInvalid, Source: source, Reason: "a value is missing or not valid"}
	}
	if c.GuardClients != nil {
		c.GuardClients = slices.Compact(slices.Sorted(slices.Values(c.GuardClients)))
	}
	return Result{State: StateTrusted, Source: source, Config: c}
}

func printable(s string, maxLength int) bool {
	return len(s) <= maxLength && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
