# Known-bad feed

Status: pre-alpha. The known-bad feed lists MCP servers with a public advisory (entries) and agent client
versions with a published vulnerability (advisories). SCN-503 and SCN-707 read it. The docs test `docs/scan/examples_test.go` runs the command of the console example here.

## The feed in use

Each release of `secruna` embeds a signed feed. `secruna scan` uses the embedded feed, or a newer one that
`secruna feed update` has installed, and contacts no host for it. The first line of the table report names the
date of the feed in use.

```console
$ secruna feed status --today 2026-12-19
source   embedded
```

`secruna feed status` prints the source (`embedded` or `updated`), the version, the date, the number of entries
and whether the feed is stale: older than 30 days at the date given with `--today` (default: today). A build from
source without a release feed prints `stale    not assessed`.

<!-- claim: CLM-feed-invalid-never-active -->
A local feed that is unsigned, signed by an unknown key or altered after signing is ignored with the diagnostic `feed_invalid`, and the embedded feed stays in use.

## Updating the feed

`secruna feed update` downloads the latest signed feed, verifies its signature and installs it in
`$SECRUNA_HOME/feed/` if its version is higher than the version in use; a lower version is refused.
<!-- claim: CLM-secruna-feed-update-hosts -->
`secruna feed update` requests the feed only from github.com, objects.githubusercontent.com and release-assets.githubusercontent.com;
when `HTTPS_PROXY` is set, it connects to that proxy and asks it for connections to these hosts only.
It is the only Scan command that downloads the feed. The docs test does not run it, because it needs the network.

## Format and contributions

The feed format is published as [feed-v1.schema.json](../schemas/feed-v1.schema.json). Its sources are the YAML
files under `feed/entries/` and `feed/advisories/` of this repository. To add or correct an entry, open a pull
request that changes one of these files and names a public source for it. A maintainer reviews the pull request;
a merged change reaches users with the next signed feed, not before.

[Scan user guide](README.md) · [Privacy](../../PRIVACY.md)
