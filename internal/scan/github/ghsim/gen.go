// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ghsim

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format, not a security primitive.
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Limits on the fixture files FixtureFiles reads.
const (
	maxFixtureFile  = 1 << 20
	maxFixtureFiles = 10000
	fillerDir       = "filler"
)

// digest is the simulator's only source of variation: SHA-256 over the seed
// and the labels, so a seed always yields the same organisation.
func digest(seed uint64, labels ...string) [32]byte {
	var b bytes.Buffer

	_ = binary.Write(&b, binary.BigEndian, seed)

	for _, l := range labels {
		b.WriteString(l)
		b.WriteByte(0)
	}

	return sha256.Sum256(b.Bytes())
}

func rnd(seed uint64, labels ...string) uint64 {
	d := digest(seed, labels...)

	return binary.BigEndian.Uint64(d[:8])
}

// below maps v into [0, n) for n >= 1.
func below(v uint64, n int) int {
	return int(v % uint64(n)) //nolint:gosec // G115: n >= 1 and the result is below n, so both conversions are exact.
}

// sha40 is a 40-hex object id derived from the seed and the labels.
func sha40(seed uint64, labels ...string) string {
	d := digest(seed, labels...)

	return hex.EncodeToString(d[:20])
}

// blobSHA is the git object id of a blob, as GitHub lists it in a tree:
// clients check fetched content against it.
func blobSHA(content []byte) string {
	d := sha1.Sum(append([]byte("blob "+strconv.Itoa(len(content))+"\x00"), content...)) //nolint:gosec // G401: git object names are SHA-1; this is no security primitive.

	return hex.EncodeToString(d[:])
}

// pick returns the set of k of the n indices with the smallest hash.
func pick(seed uint64, label string, n, k int) map[int]bool {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}

	sort.Slice(idx, func(a, b int) bool {
		ha, hb := rnd(seed, label, strconv.Itoa(idx[a])), rnd(seed, label, strconv.Itoa(idx[b]))
		if ha != hb {
			return ha < hb
		}

		return idx[a] < idx[b]
	})

	out := make(map[int]bool, k)
	for _, i := range idx[:k] {
		out[i] = true
	}

	return out
}

// repo is a generated repository: its metadata, the catalogue files planted
// in it and the number of filler files that bring it to its entry count.
type repo struct {
	Repo

	files  map[string][]byte
	filler int
}

// ancestors returns the directories above p, nearest last.
func ancestors(p string) []string {
	var out []string
	for d := path.Dir(p); d != "."; d = path.Dir(d) {
		out = append(out, d)
	}

	slices.Reverse(out)

	return out
}

// generate builds the organisation of cfg.
func generate(cfg Config) []*repo {
	variants := map[string][][]byte{}
	for _, f := range cfg.Files {
		variants[f.Path] = append(variants[f.Path], f.Content)
	}

	paths := make([]string, 0, len(variants))
	for p, v := range variants {
		paths = append(paths, p)

		slices.SortFunc(v, bytes.Compare)
	}

	slices.Sort(paths)

	n := cfg.Repos
	truncated := pick(cfg.Seed, "truncated", n, n*cfg.TruncatedPercent/100)
	archived := pick(cfg.Seed, "archived", n, n*cfg.ArchivedPercent/100)
	forks := pick(cfg.Seed, "fork", n, n*cfg.ForkPercent/100)

	repos := make([]*repo, n)

	for i := range n {
		name := fmt.Sprintf("example-%03d", i+1)
		entries := cfg.MinEntries + below(rnd(cfg.Seed, "size", name), cfg.MaxEntries-cfg.MinEntries+1)

		switch i {
		case 0:
			entries = cfg.MaxEntries
		case 1:
			entries = cfg.MinEntries
		}

		r := &repo{
			Repo: Repo{
				Name: name, Commit: sha40(cfg.Seed, name, "commit"), Private: rnd(cfg.Seed, "private", name)%4 == 0,
				Archived: archived[i], Fork: forks[i], Truncated: truncated[i], Entries: entries,
			},
			files: map[string][]byte{},
		}

		// README.md is always present; catalogue files follow while two
		// entries remain for the filler directory and one file in it.
		count, dirs := 1, map[string]bool{}

		for _, p := range paths {
			if rnd(cfg.Seed, "file", name, p)%2 != 0 {
				continue
			}

			add := 1
			if p == "README.md" {
				add = 0
			}

			var fresh []string

			for _, d := range ancestors(p) {
				if !dirs[d] {
					fresh = append(fresh, d)
				}
			}

			if count+add+len(fresh) > entries-2 {
				continue
			}

			v := variants[p]
			r.files[p] = v[below(rnd(cfg.Seed, "variant", name, p), len(v))]
			count += add + len(fresh)

			for _, d := range fresh {
				dirs[d] = true
			}
		}

		r.filler = entries - count
		if !dirs[fillerDir] {
			r.filler--
		}

		repos[i] = r
	}

	return repos
}

// node is one entry of a repository tree.
type node struct {
	path    string
	dir     bool
	sha     string
	content []byte
}

// tree returns every entry of r sorted by path.
func (r *repo) tree(seed uint64) []node {
	blobs := map[string][]byte{"README.md": []byte("# " + r.Name + "\n\nSynthetic repository of the example organisation.\n")}
	for p, c := range r.files {
		blobs[p] = c
	}

	for k := range r.filler {
		blobs[fmt.Sprintf("%s/f%05d.txt", fillerDir, k)] = fmt.Appendf(nil, "filler %d of %s\n", k, r.Name)
	}

	dirs := map[string]bool{}

	nodes := make([]node, 0, r.Entries)
	for p, c := range blobs {
		nodes = append(nodes, node{path: p, sha: blobSHA(c), content: c})

		for _, d := range ancestors(p) {
			dirs[d] = true
		}
	}

	for d := range dirs {
		nodes = append(nodes, node{path: d, dir: true, sha: sha40(seed, r.Name, "tree", d)})
	}

	slices.SortFunc(nodes, func(a, b node) int { return strings.Compare(a.path, b.path) })

	return nodes
}

// FixtureFiles reads the files of the rule fixtures below fsys
// (<rule>.tests/<case>/tree/...) and returns them at their catalogue paths:
// a dot- prefix becomes a dot and NAME.fixture.md becomes NAME.md. Files
// over 1 MiB and symbolic links are skipped; more than 10,000 files is an
// error. The result is sorted by path, then content, without duplicates.
func FixtureFiles(fsys fs.FS) ([]File, error) {
	var files []File

	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		parts := strings.Split(p, "/")
		if d.IsDir() && len(parts) == 1 && p != "." && !strings.HasSuffix(p, ".tests") {
			return fs.SkipDir
		}

		if !d.Type().IsRegular() || len(parts) < 4 || parts[2] != "tree" {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}

		if info.Size() > maxFixtureFile {
			return nil
		}

		if len(files) == maxFixtureFiles {
			return errors.New("ghsim: more than 10000 fixture files")
		}

		content, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}

		rest := parts[3:]
		for i, s := range rest {
			if name, ok := strings.CutSuffix(s, ".fixture.md"); ok {
				rest[i] = name + ".md"
			} else if name, ok := strings.CutPrefix(s, "dot-"); ok {
				rest[i] = "." + name
			}
		}

		files = append(files, File{Path: strings.Join(rest, "/"), Content: content})

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ghsim: read fixtures: %w", err)
	}

	slices.SortFunc(files, func(a, b File) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}

		return bytes.Compare(a.Content, b.Content)
	})

	return slices.CompactFunc(files, func(a, b File) bool {
		return a.Path == b.Path && bytes.Equal(a.Content, b.Content)
	}), nil
}
