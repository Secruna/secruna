# CI wrapper release preparation

Apache-2.0; standard library and the pinned YAML module. Implements tech-stack §8 and ADR 0028 level 2.
The command consumes checksums.txt and ciwrappers.json plus each file's Sigstore
bundle. ciwrappers.json has exactly version and image fields. Supply the requested
stable release independently with --tag vX.Y.Z. Outputs go to a new directory.

--compare-orb FILE only compares the packed orb under --out with a pack of the pinned
CircleCI CLI; package.sh runs it before the orb is signed.

Use --dry-run for local preparation; there is no publication command. For isolated
snapshot rehearsals only, --snapshot-key selects an ephemeral public key and .sig
files instead of Sigstore bundles. Never use that mode for release publication.
Packaging uses package.sh, the existing Azure dependency lock and local Docker.
rehearse.sh pulls nothing: it stops before any output unless the CI image is loaded by
digest for linux/amd64 and linux/arm64. It needs GNU tar.
No wrapper runtime imports this generator. No network is used by unit tests.
rehearse_integration_test.go (build tag integration) runs the snapshot rehearsal with the
pinned cosign and doubles for Docker, syft, Node and the CircleCI CLI; it builds no image.
