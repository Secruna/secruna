// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// fakeFS is a file system of fixed entries: the ownership and mode of each path and the content of
// files. A path that is not listed does not exist; errs makes Lstat of a path fail otherwise.
type fakeFS struct {
	infos map[string]Info
	data  map[string][]byte
	errs  map[string]error
	// opened, when set, is the info of the file as Open sees it (a file replaced after Lstat).
	opened *Info
}

func (f fakeFS) Lstat(name string) (Info, error) {
	if err := f.errs[name]; err != nil {
		return Info{}, err
	}
	info, ok := f.infos[name]
	if !ok {
		return Info{}, fs.ErrNotExist
	}
	return info, nil
}

func (f fakeFS) Open(name string, limit int64) ([]byte, Info, error) {
	info, err := f.Lstat(name)
	if err != nil {
		return nil, Info{}, err
	}
	if f.opened != nil {
		info = *f.opened
	}
	data := f.data[name]
	if int64(len(data)) > limit+1 {
		data = data[:limit+1]
	}
	return data, info, nil
}

const validJSON = `{"control_url":"https://control.example.com","enrolment_token":"sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ01234567",` +
	`"device_label":"{hostname}-{user}","asserted_user":"alice@example.com","guard_clients":["cursor","claude-code"],"lock_settings":true}`

func rootDir() Info  { return Info{UID: 0, Mode: fs.ModeDir | 0o755} }
func rootFile() Info { return Info{UID: 0, Mode: 0o644} }

// tree is a root-owned file at path with root-owned parent directories, as IT installs it.
func tree(path, content string) fakeFS {
	f := fakeFS{infos: map[string]Info{path: rootFile()}, data: map[string][]byte{path: []byte(content)}, errs: map[string]error{}}
	for _, dir := range parents(path) {
		f.infos[dir] = rootDir()
	}
	return f
}

// TestUnixOwnershipMatrix is the trust rule for the file sources: the file and every parent directory owned by root
// and writable by nobody else; anything else, including a link and an entry that cannot be examined, is untrusted.
func TestUnixOwnershipMatrix(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		path := map[string]string{"linux": "/etc/secruna/managed.json", "darwin": "/Library/Application Support/Secruna/managed.json"}[goos]
		dir := parents(path)[0]
		top := parents(path)[len(parents(path))-2]
		for _, tc := range []struct {
			name string
			edit func(*fakeFS)
			want State
		}{
			{"root owned, writable by root only", func(*fakeFS) {}, StateTrusted},
			{"file writable by everyone", func(f *fakeFS) { f.infos[path] = Info{Mode: 0o666} }, StateUntrusted},
			{"file writable by its group", func(f *fakeFS) { f.infos[path] = Info{Mode: 0o664} }, StateUntrusted},
			{"file owned by the user", func(f *fakeFS) { f.infos[path] = Info{UID: 501, Mode: 0o644} }, StateUntrusted},
			{"parent owned by the user", func(f *fakeFS) { f.infos[dir] = Info{UID: 501, Mode: fs.ModeDir | 0o755} }, StateUntrusted},
			{"top directory writable by everyone", func(f *fakeFS) { f.infos[top] = Info{Mode: fs.ModeDir | 0o777} }, StateUntrusted},
			{"sticky world-writable parent", func(f *fakeFS) { f.infos[dir] = Info{Mode: fs.ModeDir | fs.ModeSticky | 0o777} }, StateUntrusted},
			{"file is a link", func(f *fakeFS) { f.infos[path] = Info{Mode: fs.ModeSymlink | 0o777} }, StateUntrusted},
			{"parent is a link", func(f *fakeFS) { f.infos[dir] = Info{Mode: fs.ModeSymlink | 0o755} }, StateUntrusted},
			{"file is a directory", func(f *fakeFS) { f.infos[path] = rootDir() }, StateUntrusted},
			{"parent cannot be examined", func(f *fakeFS) { f.errs[dir] = fs.ErrPermission }, StateUntrusted},
			{"file replaced after the check", func(f *fakeFS) { f.opened = &Info{UID: 501, Mode: 0o644} }, StateUntrusted},
			{"no file", func(f *fakeFS) { delete(f.infos, path) }, StateAbsent},
		} {
			t.Run(goos+"/"+tc.name, func(t *testing.T) {
				f := tree(path, validJSON)
				tc.edit(&f)
				got := Load(t.Context(), Options{GOOS: goos, FS: f})
				if got.State != tc.want {
					t.Fatalf("state %s (%s), want %s", got.State, got.Reason, tc.want)
				}
				if got.State != StateTrusted && got.Config.EnrolmentToken != "" {
					t.Error("an untrusted source returned its token")
				}
			})
		}
	}
}

// TestDarwinProfileWithoutJSON: a configuration profile alone is not read (no plist parser); it is reported, not used.
func TestDarwinProfileWithoutJSON(t *testing.T) {
	f := fakeFS{infos: map[string]Info{darwinProfile: rootFile()}}
	got := Load(t.Context(), Options{GOOS: "darwin", FS: f})
	if got.State != StateInvalid || !strings.Contains(got.Reason, "managed.json") {
		t.Fatalf("state %s (%s), want invalid naming managed.json", got.State, got.Reason)
	}
}

func TestDarwinGroupWritableParent(t *testing.T) {
	f := tree(darwinPath, validJSON)
	f.infos["/Library/Application Support"] = Info{UID: 0, Mode: fs.ModeDir | 0o775}
	r := Load(t.Context(), Options{GOOS: "darwin", FS: f})
	if r.State != StateUntrusted || r.Config.EnrolmentToken != "" {
		t.Fatalf("group-writable parent: state %q, want untrusted without configuration", r.State)
	}
}

func TestParse(t *testing.T) {
	no := false
	for _, tc := range []struct {
		name, doc string
		want      State
	}{
		{"valid", validJSON, StateTrusted},
		{"unknown key", strings.Replace(validJSON, `"lock_settings"`, `"lock_everything"`, 1), StateInvalid},
		{"http Control", strings.Replace(validJSON, "https://", "http://", 1), StateInvalid},
		{"Control with a path", strings.Replace(validJSON, ".com\"", ".com/x\"", 1), StateInvalid},
		{"malformed token", strings.Replace(validJSON, "sce_0", "sce_", 1), StateInvalid},
		{"no token", `{"control_url":"https://control.example.com"}`, StateInvalid},
		{"unknown client", strings.Replace(validJSON, `"cursor"`, `"vim"`, 1), StateInvalid},
		{"control character in user", strings.Replace(validJSON, "alice@", `alice\u0007@`, 1), StateInvalid},
		{"trailing data", validJSON + "{}", StateInvalid},
		{"not JSON", "control_url: x", StateInvalid},
		{"too large", validJSON[:len(validJSON)-1] + `,"x":"` + strings.Repeat("a", MaxBytes) + `"}`, StateInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Load(t.Context(), Options{GOOS: "linux", FS: tree(linuxPath, tc.doc)})
			if got.State != tc.want {
				t.Fatalf("state %s (%s), want %s", got.State, got.Reason, tc.want)
			}
			if strings.Contains(got.Reason, "sce_") || strings.Contains(got.Reason, "alice") {
				t.Errorf("reason echoes the input: %s", got.Reason)
			}
		})
	}
	got := Load(t.Context(), Options{GOOS: "linux", FS: tree(linuxPath, validJSON)})
	want := Config{
		ControlURL: "https://control.example.com", EnrolmentToken: "sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ01234567", DeviceLabel: "{hostname}-{user}",
		AssertedUser: "alice@example.com", GuardClients: []string{"claude-code", "cursor"}, LockSettings: true,
	}
	if diff := cmp.Diff(want, got.Config); diff != "" {
		t.Errorf("config (-want +got):\n%s", diff)
	}
	if !got.Config.LogoutAllowed() {
		t.Error("allow_logout absent must allow logout")
	}
	if (Config{AllowLogout: &no}).LogoutAllowed() {
		t.Error("allow_logout false must refuse logout")
	}
}

func TestLabel(t *testing.T) {
	for _, tc := range []struct{ template, host, user, want string }{
		{"", "laptop-7.local", "alice", "laptop-7.local"},
		{"{hostname}-{user}", "laptop-7", `CORP\alice`, "laptop-7-CORP-alice"},
		{"dev {user}", "h", "bob", "dev bob"},
		{"{user}", "h", "", "managed-device"},
		{"{hostname}", strings.Repeat("a", 80), "", strings.Repeat("a", 64)},
	} {
		if got := (Config{DeviceLabel: tc.template}).Label(tc.host, tc.user); got != tc.want {
			t.Errorf("Label(%q, %q, %q) = %q, want %q", tc.template, tc.host, tc.user, got, tc.want)
		}
	}
}

// fakeRegistry is the policy key of the Windows registry: its values and the security descriptors of the key and its
// parents, nearest first.
type fakeRegistry struct {
	values map[string]string
	sddl   []string
	err    error
}

func (r fakeRegistry) Read(context.Context) (map[string]string, []string, error) {
	return r.values, r.sddl, r.err
}

// TestWindowsRegistryMatrix is the trust rule for the policy key: owned by SYSTEM, Administrators or TrustedInstaller,
// and no allow entry that grants a write right to anyone else, on the key and each parent.
func TestWindowsRegistryMatrix(t *testing.T) {
	const (
		admins   = "O:BAG:SYD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;CIIO;GA;;;CO)"
		user     = "S-1-5-21-1-2-3-1001"
		trustedI = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	)
	values := map[string]string{
		"control_url": "https://control.example.com", "enrolment_token": "sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ01234567",
		"guard_clients": "codex", "lock_settings": "1", "allow_logout": "0",
	}
	for _, tc := range []struct {
		name string
		reg  fakeRegistry
		want State
	}{
		{"administrators only", fakeRegistry{values, []string{admins, admins, admins}, nil}, StateTrusted},
		{"owned by TrustedInstaller", fakeRegistry{values, []string{"O:" + trustedI + "D:(A;;KA;;;" + trustedI + ")(A;;KR;;;BU)", admins}, nil}, StateTrusted},
		{"users read by mask", fakeRegistry{values, []string{"O:SYD:(A;;KA;;;SY)(A;;0x20019;;;BU)"}, nil}, StateTrusted},
		{"users may write", fakeRegistry{values, []string{admins + "(A;CI;KW;;;BU)"}, nil}, StateUntrusted},
		{"container then object inheritance", fakeRegistry{values, []string{admins + "(A;CIOI;KA;;;BU)"}, nil}, StateUntrusted},
		{"object then container inheritance", fakeRegistry{values, []string{admins + "(A;OICI;KA;;;BU)"}, nil}, StateUntrusted},
		{"inherit only", fakeRegistry{values, []string{admins + "(A;CIOIIO;KA;;;BU)"}, nil}, StateTrusted},
		{"truncated flag", fakeRegistry{values, []string{admins + "(A;IOI;KA;;;BU)"}, nil}, StateUntrusted},
		{"unknown flag", fakeRegistry{values, []string{admins + "(A;IOZZ;KA;;;BU)"}, nil}, StateUntrusted},
		{"user may write by mask", fakeRegistry{values, []string{admins + "(A;;0x2;;;" + user + ")"}, nil}, StateUntrusted},
		{"creator owner applies to the key", fakeRegistry{values, []string{admins + "(A;CI;GA;;;CO)"}, nil}, StateUntrusted},
		{"unknown right", fakeRegistry{values, []string{admins + "(A;;ZZ;;;BU)"}, nil}, StateUntrusted},
		{"owned by the user", fakeRegistry{values, []string{"O:" + user + "D:(A;;KA;;;SY)"}, nil}, StateUntrusted},
		{"no access control list", fakeRegistry{values, []string{"O:BAG:SY"}, nil}, StateUntrusted},
		{"null access control list", fakeRegistry{values, []string{"O:BAD:NO_ACCESS_CONTROL"}, nil}, StateUntrusted},
		{"parent writable by users", fakeRegistry{values, []string{admins, admins + "(A;;KA;;;BU)"}, nil}, StateUntrusted},
		{"no descriptor", fakeRegistry{values, nil, nil}, StateUntrusted},
		{"key cannot be read", fakeRegistry{nil, nil, errors.New("access denied")}, StateUntrusted},
		{"no key", fakeRegistry{nil, nil, fs.ErrNotExist}, StateAbsent},
		{"invalid value", fakeRegistry{map[string]string{"control_url": "https://control.example.com", "enrolment_token": "x"}, []string{admins}, nil}, StateInvalid},
		{"unknown value", fakeRegistry{map[string]string{"control_url": "https://control.example.com", "enrolment_token": values["enrolment_token"], "other": "1"}, []string{admins}, nil}, StateInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Load(t.Context(), Options{GOOS: "windows", Registry: tc.reg})
			if got.State != tc.want {
				t.Fatalf("state %s (%s), want %s", got.State, got.Reason, tc.want)
			}
			if tc.want == StateTrusted && (got.Config.LogoutAllowed() || !got.Config.LockSettings || !cmp.Equal(got.Config.GuardClients, []string{"codex"})) {
				t.Errorf("registry values not applied: %+v", got.Config)
			}
		})
	}
}
