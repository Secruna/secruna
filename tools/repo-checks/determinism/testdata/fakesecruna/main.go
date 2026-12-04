// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command fakesecruna is the test-only renderer of the determinism tests. It
// takes the arguments of `secruna scan` and writes, for --output json=F and
// sarif=F, the files of the requested scope with their sizes. The binary
// name selects the branch: "maporder" renders in map iteration order (the
// deliberate order dependence of the negative control), "failing" exits 3, any
// other name renders in byte order. A homeleak-<scope>-<format> name leaks
// the absolute home path only in that scope and format.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func main() {
	name := filepath.Base(os.Args[0])
	if strings.Contains(name, "failing") {
		os.Exit(3)
	}

	// Padding entries, so that two map iterations rarely agree.
	sizes := map[string]int64{}
	for i := range 200 {
		sizes[fmt.Sprintf("pad-%03d", i)] = int64(i)
	}
	scope := "repo"
	for i, a := range os.Args {
		if a == "--scope" {
			scope = os.Args[i+1]
		}
	}
	roots := map[string]string{}
	if scope != "user" {
		roots["repo"] = "."
	}
	if scope != "repo" {
		if !slices.Contains(os.Args, "--sarif-include-user") {
			os.Exit(3)
		}
		roots["home"] = os.Getenv("HOME")
	}
	var err error
	for prefix, root := range roots {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			sizes[prefix+"/"+filepath.ToSlash(rel)] = fi.Size()
			return nil
		})
		if err != nil {
			os.Exit(3)
		}
	}

	var keys []string
	for k := range sizes {
		keys = append(keys, k)
	}
	if !strings.Contains(name, "maporder") {
		slices.Sort(keys)
	}

	var b strings.Builder
	b.WriteString("{\n")
	for i, k := range keys {
		fmt.Fprintf(&b, "  %q: %d", k, sizes[k])
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")

	for _, a := range os.Args[1:] {
		if f, ok := strings.CutPrefix(a, "json="); ok {
			data := b.String()
			if strings.Contains(name, "homeleak-"+scope+"-json") && scope != "repo" {
				leak, _ := json.Marshal(os.Getenv("HOME"))
				data = string(leak) + "\n"
			}
			err = os.WriteFile(f, []byte(data), 0o600)
		}
		if f, ok := strings.CutPrefix(a, "sarif="); ok {
			data := `{"runs": ` + b.String() + "}\n"
			if strings.Contains(name, "homeleak-"+scope+"-sarif") && scope != "repo" {
				leak, _ := json.Marshal(os.Getenv("HOME"))
				data = string(leak) + "\n"
			}
			err = os.WriteFile(f, []byte(data), 0o600)
		}
		if err != nil {
			os.Exit(3)
		}
	}
}
