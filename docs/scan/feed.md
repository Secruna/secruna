# Known-bad feed

Status: pre-alpha. The known-bad feed lists MCP servers with a public advisory (entries) and agent client
versions with a published vulnerability (advisories). SCN-503 and SCN-707 read it. The docs test
`docs/scan/examples_test.go` runs the commands of the console examples here.

## The feed in use

Each release of `secruna` embeds a signed feed. `secruna scan` uses the embedded feed, or a newer one that
`secruna feed update` has installed, and contacts no host for it. The first line of the table report names the
date of the feed in use.

```console
$ secruna feed status --today 2026-12-19
source   embedded
version  …
date     …
entries  …
stale    …
```

`secruna feed status` prints the source (`embedded` or `updated`), the version, the date, the number of entries
and whether the feed is stale: older than 30 days at the date given with `--today` (default: today). In the example,
`…` stands for a value that depends on the build. A build from source without a release feed prints
`stale    not assessed`.

<!-- claim: CLM-feed-invalid-never-active -->
A local feed that is unsigned, signed by an unknown key or altered after signing is ignored with the diagnostic `feed_invalid`, and the embedded feed stays in use.

## Updating the feed

`secruna feed update` downloads the latest signed feed, verifies its signature and installs it in
`$SECRUNA_HOME/feed/` if its version is higher than the version in use; a lower version is refused. `SECRUNA_HOME`
defaults to `~/.secruna`. `secruna feed` and `secruna scan` look for the updated feed only there.
<!-- claim: CLM-secruna-feed-update-hosts -->
`secruna feed update` requests the feed only from github.com, objects.githubusercontent.com and release-assets.githubusercontent.com;
when `HTTPS_PROXY` is set, it connects to that proxy and asks it for connections to these hosts only.
It is the only Scan command that downloads the feed.

Before the feed, the command downloads the key set `feed.keyset.dsse.json` from the same release. The key set lists
the keys that may sign the feed. It is accepted only when a root key built into the binary signed it and its version
is higher than the version in use, and it is kept in `$SECRUNA_HOME/feed/state.json`. A signing key can therefore be
added or revoked without a new binary, once `secruna feed update` has run.

- A key set that is not signed by the root key, or whose version is lower than the one in use, ends the command with
  exit 1 before the feed is requested.
- A key set that was accepted stays in use when the feed that follows it is refused. A feed signed by a revoked key is
  then no longer used, also when it was installed before.
- When `state.json` does not verify, `secruna scan` and `secruna feed status` exit 3 and `secruna feed update` exits 1.
  They do not fall back to the keys in the binary, because one of these may be revoked. To start again, delete the
  file and run `secruna feed update`.

Without a connection to the feed host the command exits 1 and installs nothing:

<!-- docs-test: exit 1 -->
```console
$ secruna feed update
secruna feed: update refused: feed: the download failed: no connection to the feed host
```

The docs test runs only this case, because it uses no network; it does not run a download.

## Format and contributions

The feed format is published as [feed-v1.schema.json](../schemas/feed-v1.schema.json). Its sources are the YAML
files under `feed/entries/` and `feed/advisories/` of this repository. To add or correct an entry, open a pull
request that changes one of these files and names a public source for it. A maintainer reviews the pull request;
a merged change reaches users with the next signed feed, not before.

[Scan user guide](README.md) · [Privacy](../../PRIVACY.md)
