# benchrepo

Internal benchmark fixture generator for scan-engine §11.3 and §2.2.
Production imports: standard library only. Tests also use discovery, gitindex,
the CLI (an in-process `secruna scan`) and go-cmp.

Run from the repository root:

```sh
tools/go run ./tools/gen/benchrepo --seed 1 --out .cache/bench-10k
```

The output directory must not exist; missing parents are created. The default
output is `.cache/bench-10k`, inside the directory the repository's `.gitignore`
excludes. Do not commit generated trees. A failed generation removes
the directory it created; a killed process may leave a partial one.

Layout: 10,000 regular files outside `.git`, `node_modules` and `vendor`. The
`.git` directory holds `HEAD`, `config` and a SHA-256 version-2 index of
15,000 entries: the 10,000 repository files and the 5,000 `vendor` files.
`node_modules` (20,000 files) is untracked and listed in `.gitignore`; `vendor`
is tracked, so the scan must skip both by directory name. There are 100 YAML
workflows, plus the discovery-table Markdown source and actions lock.
No objects or commits are created: this fixture is for worktree scans, not
staged scans. The source tree reaches depth 8; instruction files occupy depths
0–9, with only depths 0–3 eligible for discovery.

Validation: `tools/go test ./tools/gen/benchrepo -v`. The test writes one tree
and compares it with a second run that keeps its files in memory.
