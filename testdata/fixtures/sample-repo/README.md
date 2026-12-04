# sample-repo

Fixture of the install matrix (`.github/workflows/install-matrix.yml`; NFR-0.4). After each
install, `secruna scan` runs on a copy of this directory, made a git work tree, with the network cut. The
files are deliberately risky so that the scan has something to report: an MCP server started through `npx`
from an unpinned package, a shell permission without limits and a workflow that runs an agent on any issue
comment. Expected: exit code 1 (a finding at `high` or above) and a report that names `SCN-601`.
Placeholder names only (`acme`).
