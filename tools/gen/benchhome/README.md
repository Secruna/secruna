# benchhome

Internal home fixture generator for scan-engine §11.3 and §2.2.
Production imports: standard library only. Tests also use discovery and go-cmp.

```sh
tools/go run ./tools/gen/benchhome --seed 1 --out .cache/bench-user
```

The destination must be new; missing parents are created. The default is
`.cache/bench-user`, which the repository's `.gitignore` excludes. Do not
commit generated trees. A failed generation removes the directory
it created; a killed process may leave a partial one. `.claude.json` is
2 MiB of JSON content (500 projects with MCP servers, allowed tools and
prompt history); less than one history entry of trailing space pads it.
The home combines Linux, macOS and Windows relative locations; system policy
paths and never-read account state are excluded. Plugin manifest, hook and MCP
files are included for the future user-plugin discovery row. Set the scan's
home/configuration roots to the fixture; do not copy it into a real home.

Validation: `tools/go test ./tools/gen/benchhome -v`.
