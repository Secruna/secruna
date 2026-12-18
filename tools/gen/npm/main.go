// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Size limits of the inputs.
const (
	maxManifest = 64 << 10
	maxText     = 1 << 20
	maxArchive  = 512 << 20
	maxBinary   = 256 << 20
)

// platform is one release target: its GoReleaser and its Node.js names.
type platform struct{ goos, goarch, nodeOS, nodeCPU string }

func platforms() []platform {
	return []platform{
		{"darwin", "arm64", "darwin", "arm64"},
		{"darwin", "amd64", "darwin", "x64"},
		{"linux", "arm64", "linux", "arm64"},
		{"linux", "amd64", "linux", "x64"},
		{"windows", "amd64", "win32", "x64"},
	}
}

func (p platform) npmKey() string { return p.nodeOS + "-" + p.nodeCPU }

func (p platform) binary() string {
	if p.goos == "windows" {
		return "secruna.exe"
	}

	return "secruna"
}

// archiveName follows name_template and format_overrides of .goreleaser.yaml.
func archiveName(version string, p platform) string {
	ext := ".tar.gz"
	if p.goos == "windows" {
		ext = ".zip"
	}

	return "secruna_" + version + "_" + p.goos + "_" + p.goarch + ext
}

// manifest is every key a template may have. Decoding refuses any other key,
// "scripts" included.
type manifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Description          string            `json:"description"`
	MCPName              string            `json:"mcpName,omitempty"`
	License              string            `json:"license"`
	Homepage             string            `json:"homepage"`
	Repository           *repository       `json:"repository"`
	Bin                  map[string]string `json:"bin,omitempty"`
	Files                []string          `json:"files"`
	OS                   []string          `json:"os,omitempty"`
	CPU                  []string          `json:"cpu,omitempty"`
	PreferUnplugged      bool              `json:"preferUnplugged,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
}

type repository struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Directory string `json:"directory"`
}

// Options are the inputs of Generate.
type Options struct {
	Dist      string // GoReleaser output: archives and checksums.txt
	Templates string // integrations/npm
	Licence   string // the LICENSE file copied into every package
	Version   string // release version without "v"
	Out       string // output directory; must not exist
}

var semver = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	var opts Options

	flags := flag.NewFlagSet("npm", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.Dist, "dist", "dist/release", "GoReleaser output with the archives and checksums.txt")
	flags.StringVar(&opts.Templates, "templates", "integrations/npm", "package templates")
	flags.StringVar(&opts.Licence, "licence", "LICENSE", "licence file copied into every package")
	flags.StringVar(&opts.Version, "version", "", "release version, without v")
	flags.StringVar(&opts.Out, "out", "dist/npm", "output directory (must not exist)")

	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}

	if err := Generate(opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen npm: %v\n", err)

		return 1
	}

	return 0
}

// Generate writes the six packages into opts.Out. Every input is read and
// verified before the first write; on an error the output is removed.
func Generate(opts Options) (err error) {
	if !semver.MatchString(opts.Version) {
		return errors.New("the version is not of the form MAJOR.MINOR.PATCH[-PRERELEASE]")
	}

	if _, statErr := os.Lstat(opts.Out); !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("the output directory %s exists or cannot be checked", opts.Out)
	}

	files, err := collect(opts)
	if err != nil {
		return err
	}

	defer func() {
		if err != nil {
			_ = os.RemoveAll(opts.Out)
		}
	}()

	for _, name := range slices.Sorted(maps.Keys(files)) {
		f := files[name]
		path := filepath.Join(opts.Out, filepath.FromSlash(name))

		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}

		err = os.WriteFile(path, f.data, f.mode)
		if err == nil {
			err = os.Chmod(path, f.mode) // WriteFile's mode is subject to the umask
		}

		if err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}

	return nil
}

type file struct {
	data []byte
	mode os.FileMode
}

// collect reads and verifies every input and returns the output files by
// slash path.
func collect(opts Options) (map[string]file, error) {
	licence, err := readBounded(opts.Licence, maxText)
	if err != nil {
		return nil, err
	}

	sums, err := readChecksums(filepath.Join(opts.Dist, "checksums.txt"))
	if err != nil {
		return nil, err
	}

	out := make(map[string]file)
	common := func(dir string, m manifest) error {
		readme, err := readBounded(filepath.Join(opts.Templates, dir, "README.md"), maxText)
		if err != nil {
			return err
		}

		m.Version = opts.Version

		data, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return fmt.Errorf("%s/package.json: %w", dir, err)
		}

		out[dir+"/package.json"] = file{append(data, '\n'), 0o644}
		out[dir+"/README.md"] = file{readme, 0o644}
		out[dir+"/LICENSE"] = file{licence, 0o644}

		return nil
	}

	cli, err := readManifest(filepath.Join(opts.Templates, "cli", "package.json"))
	if err != nil {
		return nil, err
	}

	if cli.Name != "@secruna/cli" || !slices.Equal(cli.Files, []string{"bin/secruna.js"}) || len(cli.OptionalDependencies) != len(platforms()) {
		return nil, errors.New("cli/package.json: want name @secruna/cli, files [bin/secruna.js] and one optional dependency per platform")
	}

	launcher, err := readBounded(filepath.Join(opts.Templates, "cli", "bin", "secruna.js"), maxText)
	if err != nil {
		return nil, err
	}

	out["cli/bin/secruna.js"] = file{launcher, 0o755}

	for _, p := range platforms() {
		dir := "cli-" + p.npmKey()
		if _, ok := cli.OptionalDependencies["@secruna/"+dir]; !ok {
			return nil, fmt.Errorf("cli/package.json: no optional dependency @secruna/%s", dir)
		}

		cli.OptionalDependencies["@secruna/"+dir] = opts.Version

		m, err := readManifest(filepath.Join(opts.Templates, dir, "package.json"))
		if err != nil {
			return nil, err
		}

		if m.Name != "@secruna/"+dir || !slices.Equal(m.OS, []string{p.nodeOS}) || !slices.Equal(m.CPU, []string{p.nodeCPU}) ||
			!slices.Equal(m.Files, []string{"bin/" + p.binary()}) || len(m.Bin) > 0 || len(m.OptionalDependencies) > 0 {
			return nil, fmt.Errorf("%s/package.json: want name @secruna/%s, os %s, cpu %s, files [bin/%s], no bin and no dependencies",
				dir, dir, p.nodeOS, p.nodeCPU, p.binary())
		}

		binary, err := binaryOf(opts.Dist, archiveName(opts.Version, p), p.binary(), sums)
		if err != nil {
			return nil, err
		}

		out[dir+"/bin/"+p.binary()] = file{binary, 0o755}

		if err := common(dir, m); err != nil {
			return nil, err
		}
	}

	if err := common("cli", cli); err != nil {
		return nil, err
	}

	return out, nil
}

// readManifest decodes one template strictly: one JSON object with only the
// keys of manifest.
func readManifest(path string) (manifest, error) {
	var m manifest

	data, err := readBounded(path, maxManifest)
	if err != nil {
		return m, err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("%s: %w (a key outside the template schema, such as scripts, is refused)", path, err)
	}

	if dec.More() {
		return m, fmt.Errorf("%s: more than one JSON value", path)
	}

	return m, nil
}

// readChecksums reads GoReleaser's checksums.txt: "<sha256 hex>  <file>".
func readChecksums(path string) (map[string]string, error) {
	data, err := readBounded(path, maxText)
	if err != nil {
		return nil, err
	}

	sums := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			return nil, errors.New("checksums.txt: a line is not '<sha256>  <file>'")
		}

		sums[fields[1]] = fields[0]
	}

	return sums, scanner.Err()
}

// binaryOf verifies one archive against checksums.txt and returns the one
// regular file named binary at its top level.
func binaryOf(dist, name, binary string, sums map[string]string) ([]byte, error) {
	want, ok := sums[name]
	if !ok {
		return nil, fmt.Errorf("checksums.txt has no entry for %s", name)
	}

	data, err := readBounded(filepath.Join(dist, name), maxArchive)
	if err != nil {
		return nil, err
	}

	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("%s: the checksum does not match checksums.txt", name)
	}

	var found [][]byte

	take := func(r io.Reader) error {
		body, err := readLimited(r, maxBinary)
		found = append(found, body)

		return err
	}

	if strings.HasSuffix(name, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		for _, f := range zr.File {
			if f.Name != binary || !f.Mode().IsRegular() {
				continue
			}

			rc, err := f.Open()
			if err == nil {
				err = take(rc)
				_ = rc.Close()
			}

			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		tr := tar.NewReader(gz)
		for h, err := tr.Next(); !errors.Is(err, io.EOF); h, err = tr.Next() {
			if err == nil && h.Name == binary && h.Typeflag == tar.TypeReg {
				err = take(tr)
			}

			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}

	if len(found) != 1 {
		return nil, fmt.Errorf("%s: want exactly one binary %s at the top level, found %d", name, binary, len(found))
	}

	return found[0], nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the release workflow names the inputs by flag; reading them is the purpose
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := readLimited(f, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return data, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}

	return data, nil
}
