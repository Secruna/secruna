# CI wrapper release preparation

Apache-2.0; standard library only. Implements tech-stack §8 and ADR 0028 level 2.
The command consumes checksums.txt and ciwrappers.json plus each file's Sigstore
bundle. ciwrappers.json has exactly version and image fields. Supply the requested
stable release independently with --tag vX.Y.Z. Outputs go to a new directory.

Use --dry-run for local preparation; there is no publication command. For isolated
snapshot rehearsals only, --snapshot-key selects an ephemeral public key and .sig
files instead of Sigstore bundles. Never use that mode for release publication.
Packaging uses package.sh, the existing Azure dependency lock and local Docker.
No wrapper runtime imports this generator. No network is used by unit tests.
