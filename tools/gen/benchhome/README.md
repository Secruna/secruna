# benchhome

Internal home fixture generator for scan-engine §11.3 and §2.2.
Production imports: standard library only. Tests also use discovery, the CLI
(an in-process `secruna scan --scope user`) and go-cmp.

```sh
tools/go run ./tools/gen/benchhome --seed 1 --out .cache/bench-user
```

The destination must be new; missing parents are created. The default is
`.cache/bench-user`, which the repository's `.gitignore` excludes. Do not
commit generated trees. A failed generation removes the directory
it created; a killed process may leave a partial one. `.claude.json` is
2 MiB of JSON content (500 projects with MCP servers, allowed tools and
prompt history); less than one history entry of trailing space pads it.
The other client files carry 10 MCP servers, 21 allow rules or 6 hooks each (the
plugin has one hook), in the format of their client. The values are synthetic:
the numbers are fixed, not measured from real homes. A scan reports three
findings: two broad shell rules and the hook of the plugin.
The home combines Linux, macOS and Windows relative locations; system policy
paths and never-read account state are excluded. Plugin manifest, hook and MCP
files are included for the future user-plugin discovery row. Set the scan's
home/configuration roots to the fixture; do not copy it into a real home.
To measure a relocated root, move the directory and set its variable, for
example `CODEX_HOME`; the tests check that the scan then reports the same.

Validation: `tools/go test ./tools/gen/benchhome -v`.
