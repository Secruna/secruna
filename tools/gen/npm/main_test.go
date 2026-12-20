// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const testVersion = "0.1.0-SNAPSHOT-abc1234"

// repo is the repository root seen from this package.
const repo = "../../.."

// fakeDist writes what GoReleaser leaves in dist/release: one archive per
// platform (binary, LICENSE, NOTICE, THIRD_PARTY_NOTICES) and checksums.txt.
// The "binary" is the text "bin <goos>/<goarch>".
func fakeDist(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	var sums []string

	for _, p := range platforms() {
		name := archiveName(testVersion, p)
		body := archiveBytes(t, p, map[string]string{p.binary(): "bin " + p.goos + "/" + p.goarch, "LICENSE": "l", "NOTICE": "n", "THIRD_PARTY_NOTICES": "t"})

		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}

		sum := sha256.Sum256(body)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+name)
	}

	sort.Strings(sums)
	writeFile(t, filepath.Join(dir, "checksums.txt"), strings.Join(sums, "\n")+"\n")

	return dir
}

func archiveBytes(t *testing.T, p platform, files map[string]string) []byte {
	t.Helper()

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}

	sort.Strings(names)

	var buf bytes.Buffer

	if p.goos == "windows" {
		zw := zip.NewWriter(&buf)
		for _, name := range names {
			w, err := zw.Create(name)
			if err == nil {
				_, err = w.Write([]byte(files[name]))
			}

			if err != nil {
				t.Fatalf("zip: %v", err)
			}
		}

		if err := zw.Close(); err != nil {
			t.Fatalf("zip: %v", err)
		}

		return buf.Bytes()
	}

	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, name := range names {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("tar: %v", err)
		}

		if _, err := tw.Write([]byte(files[name])); err != nil {
			t.Fatalf("tar: %v", err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("tar: %v", err)
	}

	if err := gz.Close(); err != nil {
		t.Fatalf("gzip: %v", err)
	}

	return buf.Bytes()
}

func writeFile(t *testing.T, name, text string) {
	t.Helper()

	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func options(t *testing.T, dist string) Options {
	t.Helper()

	return Options{
		Dist:      dist,
		Templates: filepath.Join(repo, "integrations", "npm"),
		Licence:   filepath.Join(repo, "LICENSE"),
		Version:   testVersion,
		Out:       filepath.Join(t.TempDir(), "npm"),
	}
}

// tree returns every regular file under dir with its content, and the mode
// of each file under a bin/ directory.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()

	got := make(map[string]string)

	fsys := os.DirFS(dir)

	err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}

		got[rel] = string(data)

		if info, err := d.Info(); err == nil && strings.Contains(rel, "/bin/") && runtime.GOOS != "windows" {
			got[rel+" mode"] = info.Mode().Perm().String()
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	return got
}

func TestGenerateStampsVersionsAndCopiesBinaries(t *testing.T) {
	t.Parallel()

	opts := options(t, fakeDist(t))
	if err := Generate(opts); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	got := tree(t, opts.Out)

	licence, err := os.ReadFile(opts.Licence)
	if err != nil {
		t.Fatalf("read licence: %v", err)
	}

	var names []string
	for name := range got {
		names = append(names, name)
	}

	sort.Strings(names)

	want := []string{"cli/LICENSE", "cli/README.md", "cli/bin/secruna.js", "cli/bin/secruna.js mode", "cli/package.json"}
	for _, p := range platforms() {
		dir := "cli-" + p.npmKey()
		want = append(want, dir+"/LICENSE", dir+"/README.md", dir+"/bin/"+p.binary(), dir+"/bin/"+p.binary()+" mode", dir+"/package.json")
	}

	sort.Strings(want)

	if diff := cmp.Diff(want, names); diff != "" {
		t.Fatalf("generated files (-want +got):\n%s", diff)
	}

	var main struct {
		Version  string            `json:"version"`
		MCPName  string            `json:"mcpName"`
		Optional map[string]string `json:"optionalDependencies"`
	}

	if err := json.Unmarshal([]byte(got["cli/package.json"]), &main); err != nil {
		t.Fatalf("cli/package.json: %v", err)
	}

	wantOptional := make(map[string]string)

	for _, p := range platforms() {
		dir := "cli-" + p.npmKey()
		wantOptional["@secruna/cli-"+p.npmKey()] = testVersion

		if bin := got[dir+"/bin/"+p.binary()]; bin != "bin "+p.goos+"/"+p.goarch {
			t.Errorf("%s binary = %q, want the binary of %s/%s", dir, bin, p.goos, p.goarch)
		}

		if mode := got[dir+"/bin/"+p.binary()+" mode"]; mode != "-rwxr-xr-x" {
			t.Errorf("%s binary mode = %s, want -rwxr-xr-x", dir, mode)
		}

		var pkg struct {
			Name    string   `json:"name"`
			Version string   `json:"version"`
			OS      []string `json:"os"`
			CPU     []string `json:"cpu"`
		}

		if err := json.Unmarshal([]byte(got[dir+"/package.json"]), &pkg); err != nil {
			t.Fatalf("%s/package.json: %v", dir, err)
		}

		if diff := cmp.Diff([]string{"@secruna/cli-" + p.npmKey(), testVersion, p.nodeOS, p.nodeCPU},
			[]string{pkg.Name, pkg.Version, strings.Join(pkg.OS, ","), strings.Join(pkg.CPU, ",")}); diff != "" {
			t.Errorf("%s/package.json name, version, os, cpu (-want +got):\n%s", dir, diff)
		}

		if got[dir+"/LICENSE"] != string(licence) {
			t.Errorf("%s/LICENSE is not the repository LICENSE", dir)
		}
	}

	if main.Version != testVersion {
		t.Errorf("cli version = %q, want %q", main.Version, testVersion)
	}

	// The MCP Registry accepts an npm package only when its package.json
	// names the registry entry.
	if main.MCPName != "io.github.Secruna/secruna" {
		t.Errorf("cli mcpName = %q, want io.github.Secruna/secruna", main.MCPName)
	}

	if diff := cmp.Diff(wantOptional, main.Optional); diff != "" {
		t.Errorf("cli optionalDependencies (-want +got):\n%s", diff)
	}

	// The same input gives the same bytes.
	again := opts
	again.Out = filepath.Join(t.TempDir(), "npm")

	if err := Generate(again); err != nil {
		t.Fatalf("Generate again: %v", err)
	}

	if diff := cmp.Diff(got, tree(t, again.Out)); diff != "" {
		t.Errorf("second run differs (-first +second):\n%s", diff)
	}
}

// Every template of integrations/npm decodes strictly: a "scripts" key (an
// install hook among them) or any other unknown key stops the generator, so
// no install script can reach a published package. This test runs in
// "make test", so a hook added to a template fails the build (NFR-0.6).
func TestTemplatesHaveNoInstallScripts(t *testing.T) {
	t.Parallel()

	templates := filepath.Join(repo, "integrations", "npm")

	for _, dir := range append([]string{"cli"}, platformDirs()...) {
		if _, err := readManifest(filepath.Join(templates, dir, "package.json")); err != nil {
			t.Errorf("%s/package.json: %v", dir, err)
		}
	}

	bad := filepath.Join(t.TempDir(), "package.json")
	for _, text := range []string{
		`{"name":"@secruna/cli","version":"0.0.0","scripts":{"postinstall":"node x.js"}}`,
		`{"name":"@secruna/cli","version":"0.0.0","scripts":{}}`,
		`{"name":"@secruna/cli","version":"0.0.0","gypfile":true}`,
		`{"name":"@secruna/cli"`,
	} {
		writeFile(t, bad, text)

		if _, err := readManifest(bad); err == nil {
			t.Errorf("readManifest(%s) = nil error, want a refusal", text)
		}
	}
}

func platformDirs() []string {
	var dirs []string
	for _, p := range platforms() {
		dirs = append(dirs, "cli-"+p.npmKey())
	}

	return dirs
}

// Absent, mismatched or unparsable input stops the generator; nothing is
// half-written as a success.
func TestGenerateFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		edit  func(t *testing.T, opts *Options)
		error string
	}{
		{"bad version", func(_ *testing.T, o *Options) { o.Version = "v1" }, "version"},
		{"empty version", func(_ *testing.T, o *Options) { o.Version = "" }, "version"},
		{"output exists", func(t *testing.T, o *Options) { o.Out = t.TempDir() }, "exists"},
		{"no checksums", func(t *testing.T, o *Options) {
			if err := os.Remove(filepath.Join(o.Dist, "checksums.txt")); err != nil {
				t.Fatal(err)
			}
		}, "checksums.txt"},
		{"archive missing", func(t *testing.T, o *Options) {
			if err := os.Remove(filepath.Join(o.Dist, archiveName(testVersion, platforms()[0]))); err != nil {
				t.Fatal(err)
			}
		}, "secruna_"},
		{"archive changed", func(t *testing.T, o *Options) {
			writeFile(t, filepath.Join(o.Dist, archiveName(testVersion, platforms()[1])), "tampered")
		}, "checksum"},
		{"other version", func(_ *testing.T, o *Options) { o.Version = "0.2.0" }, "checksums.txt"},
		{"archive without binary", func(t *testing.T, o *Options) {
			p := platforms()[2]
			body := archiveBytes(t, p, map[string]string{"LICENSE": "l"})
			name := archiveName(testVersion, p)
			writeFile(t, filepath.Join(o.Dist, name), string(body))

			sum := sha256.Sum256(body)
			writeFile(t, filepath.Join(o.Dist, "checksums.txt"), replaceSum(t, o.Dist, name, hex.EncodeToString(sum[:])))
		}, "binary"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := options(t, fakeDist(t))
			tc.edit(t, &opts)

			err := Generate(opts)
			if err == nil || !strings.Contains(err.Error(), tc.error) {
				t.Errorf("Generate = %v, want an error mentioning %q", err, tc.error)
			}
		})
	}
}

func replaceSum(t *testing.T, dist, name, sum string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(dist, "checksums.txt"))
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i, line := range lines {
		if strings.HasSuffix(line, "  "+name) {
			lines[i] = sum + "  " + name
		}
	}

	return strings.Join(lines, "\n") + "\n"
}
